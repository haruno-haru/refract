defmodule Refract.Test do
  @moduledoc """
  Dual-mode testing harness comparing pure-Elixir IR simulation (`Refract.Sim`)
  against live Linux kernel `BPF_PROG_TEST_RUN` (`Refract.TestRun`).

  Modes:
    * `:sim` - executes the IR in pure Elixir on both macOS and Linux
    * `:kernel` - loads the compiled ELF into the Linux kernel, populates any
      initial `:maps`, executes `BPF_PROG_TEST_RUN`, reads back updated maps,
      and closes the object cleanly
    * `:both` - executes both `:sim` and `:kernel` on the same packet and
      reports action parity (`parity: sim.action == kernel.action`)
    * `:auto` (default) - runs `:sim` on macOS, and on Linux runs `:both` when
      `verify_kernel: true` or `:sim` otherwise
  """

  alias Refract.Compiler.Pure
  alias Refract.Diagnostics
  alias Refract.Globals
  alias Refract.IR
  alias Refract.IR.MapDef
  alias Refract.IR.Program
  alias Refract.Map, as: BpfMap
  alias Refract.Native
  alias Refract.Packet
  alias Refract.Sim
  alias Refract.TestRun

  @drop_counter_prefix "__refract_rb_drops_"

  @type mode :: :auto | :sim | :kernel | :both

  @doc """
  Executes `hook_name` of `module_or_ir` against `packet_bin` in `:auto`,
  `:sim`, `:kernel`, or `:both` mode.

  Options:
    * `:mode` - `:auto` (default), `:sim`, `:kernel`, or `:both`
    * `:verify_kernel` - when `true` and `:mode` is `:auto` on Linux, runs
      `:both` (default `false`)
    * `:maps` - initial map entries (`%{map_id_or_name => ...}`) populated for
      both simulator and kernel runs
    * `:repeat` - `BPF_PROG_TEST_RUN` repetition count (default `1`)
    * `:data_out_size` - requested output packet buffer size for kernel runs
    * `:cpu` - optional target CPU index for kernel runs
    * `:assert_parity` - when `true` in `:both` mode, returns
      `{:error, {:parity_mismatch, ...}}` if simulator and kernel actions differ
      (default `false`)
    * Simulator state options (`:debug_trace`, `:debug_sample`, `:sample`,
      `:ringbuf`, `:ringbuf_capacity`, `:drops`, `:sample_seq`) are forwarded
      to `Refract.Sim.run/4`.
  """
  @spec run(module() | IR.Module.t() | map(), atom() | String.t(), binary(), keyword() | map()) ::
          {:ok, map()} | {:error, term()}
  def run(module_or_ir, hook_name, packet_bin, opts \\ [])
      when is_binary(packet_bin) and (is_list(opts) or is_map(opts)) do
    opts_kw = normalize_opts(opts)

    with {:ok, resolved_mode} <- resolve_mode(opts_kw) do
      case resolved_mode do
        :sim ->
          run_sim(module_or_ir, hook_name, packet_bin, opts_kw)

        :kernel ->
          run_kernel(module_or_ir, hook_name, packet_bin, opts_kw)

        :both ->
          run_both(module_or_ir, hook_name, packet_bin, opts_kw)
      end
    end
  end

  @doc """
  Like `run/4`, unwrapping `{:ok, result}` and raising on execution error or
  simulator/kernel parity mismatch in `:both` mode.
  """
  @spec run!(module() | IR.Module.t() | map(), atom() | String.t(), binary(), keyword() | map()) ::
          map()
  def run!(module_or_ir, hook_name, packet_bin, opts \\ []) do
    opts_kw = normalize_opts(opts)

    case run(module_or_ir, hook_name, packet_bin, Keyword.put_new(opts_kw, :assert_parity, true)) do
      {:ok, result} ->
        result

      {:error, reason} ->
        raise RuntimeError, "Refract.Test.run! failed: #{inspect(reason)}"
    end
  end

  @doc """
  Resolves the effective execution mode (`:sim`, `:kernel`, or `:both`) given
  options and the current host OS.
  """
  @spec resolve_mode(keyword(), tuple()) :: {:ok, :sim | :kernel | :both} | {:error, term()}
  def resolve_mode(opts, os_type \\ :os.type()) when is_list(opts) do
    mode = Keyword.get(opts, :mode, :auto)
    verify_kernel = Keyword.get(opts, :verify_kernel, false)

    case mode do
      :sim ->
        {:ok, :sim}

      :kernel ->
        {:ok, :kernel}

      :both ->
        {:ok, :both}

      :auto ->
        if os_type == {:unix, :linux} and verify_kernel == true do
          {:ok, :both}
        else
          {:ok, :sim}
        end

      other ->
        {:error, {:invalid_test_mode, other}}
    end
  end

  @doc """
  Decodes a raw kernel `BPF_PROG_TEST_RUN` return value according to `hook`.
  """
  @spec decode_hook_action(Program.hook(), non_neg_integer()) ::
          atom() | {:raw, non_neg_integer()}
  def decode_hook_action(:xdp, retval), do: TestRun.decode_xdp_action(retval)

  def decode_hook_action({:tcx, _dir}, 0), do: :pass
  def decode_hook_action({:tcx, _dir}, 2), do: :drop
  def decode_hook_action({:tcx, _dir}, 7), do: :redirect
  def decode_hook_action({:tcx, _dir}, 0xFFFF_FFFF), do: :next
  def decode_hook_action({:tcx, _dir}, n) when is_integer(n) and n >= 0, do: {:raw, n}

  def decode_hook_action({:cgroup_skb, _dir}, retval),
    do: TestRun.decode_cgroup_skb_action(retval)

  def decode_hook_action({:tracepoint, _target}, 0), do: :ok
  def decode_hook_action({:tracepoint, _target}, n) when is_integer(n) and n >= 0, do: {:raw, n}

  # ==================== Mode Implementations ====================

  defp run_sim(module_or_ir, hook_name, packet_bin, opts) do
    sim_state = extract_sim_state(opts)
    res = Sim.run(module_or_ir, hook_name, packet_bin, sim_state)
    {:ok, Map.put(res, :mode, :sim)}
  rescue
    e in ArgumentError -> {:error, {:invalid_target, Exception.message(e)}}
  end

  defp run_both(module_or_ir, hook_name, packet_bin, opts) do
    with {:ok, sim_res} <- run_sim(module_or_ir, hook_name, packet_bin, opts),
         {:ok, kernel_res} <- run_kernel(module_or_ir, hook_name, packet_bin, opts) do
      parity = sim_res.action == kernel_res.action

      if Keyword.get(opts, :assert_parity, false) and not parity do
        {:error,
         {:parity_mismatch,
          %{
            hook: hook_name,
            sim_action: sim_res.action,
            kernel_action: kernel_res.action,
            sim: sim_res,
            kernel: kernel_res
          }}}
      else
        {:ok,
         %{
           mode: :both,
           action: kernel_res.action,
           parity: parity,
           sim: sim_res,
           kernel: kernel_res
         }}
      end
    end
  end

  defp run_kernel(module_or_ir, hook_name, packet_bin, opts) do
    with {:ok, %{elf: elf, ir: ir, source_map: source_map}} <- resolve_artifacts(module_or_ir),
         {:ok, %Program{} = prog} <- find_program(ir, hook_name),
         {:ok, %{object: obj}} <- Native.object_open_mem(elf, %{}) do
      try do
        kernel_packet =
          if match?({:cgroup_skb, _}, prog.hook) do
            Packet.ensure_ethernet(packet_bin)
          else
            packet_bin
          end

        with :ok <- apply_optional_globals(obj, Keyword.get(opts, :globals)),
             :ok <- load_with_diagnostics(obj, source_map, prog.c_name),
             :ok <- populate_kernel_maps(obj, ir, Keyword.get(opts, :maps, %{})),
             {:ok, tr} <-
               TestRun.run(obj, prog.c_name, kernel_packet, extract_test_run_opts(opts)),
             {:ok, updated_maps, rb_drops} <- read_kernel_maps(obj, ir) do
          action = decode_hook_action(prog.hook, tr.retval)

          {:ok,
           %{
             mode: :kernel,
             action: action,
             retval: tr.retval,
             duration_ns: tr.duration_ns,
             data_out: tr.data_out,
             maps: updated_maps,
             ringbuf_drops: rb_drops
           }}
        end
      after
        Native.object_close(obj)
      end
    end
  end

  # ==================== Artifact & Program Resolution ====================

  defp resolve_artifacts(mod) when is_atom(mod) do
    Code.ensure_loaded!(mod)

    if function_exported?(mod, :__refract__, 1) do
      {:ok,
       %{
         elf: mod.__refract__(:elf),
         ir: IR.normalize(mod.__refract__(:ir)),
         source_map: mod.__refract__(:source_map)
       }}
    else
      {:error, {:not_a_refract_module, mod}}
    end
  end

  defp resolve_artifacts(%{elf: elf, ir: %IR.Module{} = ir} = compiled) when is_binary(elf) do
    {:ok,
     %{
       elf: elf,
       ir: IR.normalize(ir),
       source_map: Map.get(compiled, :source_map, %{})
     }}
  end

  defp resolve_artifacts(%IR.Module{} = ir) do
    with {:ok, compiled} <- Pure.compile_ir(ir) do
      {:ok, %{elf: compiled.elf, ir: compiled.ir, source_map: compiled.source_map}}
    end
  end

  defp resolve_artifacts(other), do: {:error, {:invalid_test_target, other}}

  defp find_program(%IR.Module{programs: progs}, hook_name) do
    name_str = to_string(hook_name)

    case Enum.find(progs, fn %Program{name: n, c_name: cn} ->
           n == hook_name or cn == name_str
         end) do
      %Program{} = prog -> {:ok, prog}
      nil -> {:error, {:unknown_hook, hook_name, Enum.map(progs, & &1.name)}}
    end
  end

  defp apply_optional_globals(_obj, nil), do: :ok
  defp apply_optional_globals(obj, globals), do: Globals.apply_globals(obj, globals)

  defp load_with_diagnostics(obj, source_map, prog_name) do
    case Native.object_load(obj) do
      :ok ->
        :ok

      {:error, {errno, log}}
      when is_binary(log) and is_map(source_map) and map_size(source_map) > 0 ->
        {:error, {errno, Diagnostics.format_verifier_error(log, source_map, program: prog_name)}}

      {:error, _} = err ->
        err
    end
  end

  # ==================== Kernel Map Seeding & Readback ====================

  defp populate_kernel_maps(_obj, _ir, initial_maps) when map_size(initial_maps) == 0, do: :ok

  defp populate_kernel_maps(obj, %IR.Module{maps: map_defs}, initial_maps)
       when is_map(initial_maps) do
    Enum.reduce_while(map_defs, :ok, fn %MapDef{} = m, :ok ->
      case fetch_initial_map_entries(initial_maps, m) do
        :error ->
          {:cont, :ok}

        {:ok, entries} ->
          case seed_single_map(obj, m, entries) do
            :ok -> {:cont, :ok}
            {:error, _} = err -> {:halt, err}
          end
      end
    end)
  end

  defp fetch_initial_map_entries(initial_maps, %MapDef{id: id, name: name}) do
    cond do
      Map.has_key?(initial_maps, id) -> {:ok, Map.fetch!(initial_maps, id)}
      Map.has_key?(initial_maps, name) -> {:ok, Map.fetch!(initial_maps, name)}
      true -> :error
    end
  end

  defp seed_single_map(_obj, %MapDef{kind: :ringbuf}, _entries), do: :ok

  defp seed_single_map(obj, %MapDef{kind: :percpu_array} = m, entries) when is_map(entries) do
    with {:ok, ncpus} <- BpfMap.num_possible_cpus() do
      zero_bin = :binary.copy(<<0>>, m.value_size)

      Enum.reduce_while(entries, :ok, fn {slot, val}, :ok ->
        with {:ok, key_bin} <- encode_array_key(slot),
             {:ok, val_bin} <- encode_value_bin(val, m.value_size) do
          percpu_vals = [val_bin | List.duplicate(zero_bin, max(ncpus - 1, 0))]

          case BpfMap.update_percpu(obj, m.name, key_bin, percpu_vals, :any) do
            :ok -> {:cont, :ok}
            {:error, _} = err -> {:halt, err}
          end
        else
          {:error, _} = err -> {:halt, err}
        end
      end)
    end
  end

  defp seed_single_map(obj, %MapDef{kind: :array} = m, entries) when is_map(entries) do
    Enum.reduce_while(entries, :ok, fn {slot, val}, :ok ->
      with {:ok, key_bin} <- encode_array_key(slot),
           {:ok, val_bin} <- encode_value_bin(val, m.value_size),
           :ok <- BpfMap.update(obj, m.name, key_bin, val_bin, :any) do
        {:cont, :ok}
      else
        {:error, _} = err -> {:halt, err}
      end
    end)
  end

  defp seed_single_map(obj, %MapDef{kind: :lpm_trie} = m, entries) do
    entries
    |> normalize_kv_entries(1)
    |> Enum.reduce_while(:ok, fn {raw_key, raw_val}, :ok ->
      with {:ok, key_bin} <- encode_lpm_key(raw_key, m),
           {:ok, val_bin} <- encode_value_bin(raw_val, m.value_size),
           :ok <- BpfMap.update(obj, m.name, key_bin, val_bin, :any) do
        {:cont, :ok}
      else
        {:error, _} = err -> {:halt, err}
      end
    end)
  end

  defp seed_single_map(obj, %MapDef{kind: kind} = m, entries)
       when kind in [:hash, :lru_hash] do
    entries
    |> normalize_kv_entries(1)
    |> Enum.reduce_while(:ok, fn {raw_key, raw_val}, :ok ->
      with {:ok, key_bin} <- encode_hash_key(raw_key, m.key_size),
           {:ok, val_bin} <- encode_value_bin(raw_val, m.value_size),
           :ok <- BpfMap.update(obj, m.name, key_bin, val_bin, :any) do
        {:cont, :ok}
      else
        {:error, _} = err -> {:halt, err}
      end
    end)
  end

  defp seed_single_map(obj, %MapDef{kind: :percpu_hash} = m, entries) do
    with {:ok, ncpus} <- BpfMap.num_possible_cpus() do
      zero_bin = :binary.copy(<<0>>, m.value_size)

      entries
      |> normalize_kv_entries(1)
      |> Enum.reduce_while(:ok, fn {raw_key, raw_val}, :ok ->
        with {:ok, key_bin} <- encode_hash_key(raw_key, m.key_size),
             {:ok, val_bin} <- encode_value_bin(raw_val, m.value_size),
             :ok <-
               BpfMap.update_percpu(
                 obj,
                 m.name,
                 key_bin,
                 [val_bin | List.duplicate(zero_bin, max(ncpus - 1, 0))],
                 :any
               ) do
          {:cont, :ok}
        else
          {:error, _} = err -> {:halt, err}
        end
      end)
    end
  end

  defp read_kernel_maps(obj, %IR.Module{maps: map_defs}) do
    Enum.reduce_while(map_defs, {:ok, %{}, %{}}, fn %MapDef{} = m, {:ok, maps_acc, drops_acc} ->
      case read_single_map(obj, m) do
        {:ok, :skip} ->
          {:cont, {:ok, maps_acc, drops_acc}}

        {:ok, data} ->
          drops_acc =
            case m.name do
              @drop_counter_prefix <> stream_name ->
                Map.put(drops_acc, stream_name, Map.get(data, 0, 0))

              _ ->
                drops_acc
            end

          {:cont, {:ok, Map.put(maps_acc, m.id, data), drops_acc}}

        {:error, _} = err ->
          {:halt, err}
      end
    end)
  end

  defp read_single_map(_obj, %MapDef{kind: :ringbuf}), do: {:ok, :skip}

  defp read_single_map(obj, %MapDef{kind: :percpu_array, value_size: 8} = m) do
    0..(m.max_entries - 1)
    |> Enum.reduce_while({:ok, %{}}, fn slot, {:ok, acc} ->
      case BpfMap.lookup_percpu_sum_u64(obj, m.name, <<slot::little-unsigned-32>>) do
        {:ok, total} -> {:cont, {:ok, Map.put(acc, slot, total)}}
        :not_found -> {:cont, {:ok, acc}}
        {:error, _} = err -> {:halt, err}
      end
    end)
  end

  defp read_single_map(obj, %MapDef{kind: :percpu_array} = m) do
    0..(m.max_entries - 1)
    |> Enum.reduce_while({:ok, %{}}, fn slot, {:ok, acc} ->
      case BpfMap.lookup_percpu(obj, m.name, <<slot::little-unsigned-32>>) do
        {:ok, bins} -> {:cont, {:ok, Map.put(acc, slot, bins)}}
        :not_found -> {:cont, {:ok, acc}}
        {:error, _} = err -> {:halt, err}
      end
    end)
  end

  defp read_single_map(obj, %MapDef{kind: :array} = m) do
    0..(m.max_entries - 1)
    |> Enum.reduce_while({:ok, %{}}, fn slot, {:ok, acc} ->
      case BpfMap.lookup(obj, m.name, <<slot::little-unsigned-32>>) do
        {:ok, bin} -> {:cont, {:ok, Map.put(acc, slot, decode_scalar_bin(bin))}}
        :not_found -> {:cont, {:ok, acc}}
        {:error, _} = err -> {:halt, err}
      end
    end)
  end

  defp read_single_map(obj, %MapDef{kind: kind} = m)
       when kind in [:hash, :lru_hash, :lpm_trie, :percpu_hash] do
    case BpfMap.dump(obj, m.name) do
      {:ok, entries} -> {:ok, Map.new(entries)}
      {:error, _} -> {:ok, %{}}
    end
  end

  # ==================== Key / Value Encoding Helpers ====================

  defp normalize_kv_entries(%MapSet{} = set, default_val) do
    Enum.map(MapSet.to_list(set), &{&1, default_val})
  end

  defp normalize_kv_entries(map, _default_val) when is_map(map), do: Map.to_list(map)

  defp normalize_kv_entries(list, default_val) when is_list(list) do
    Enum.map(list, fn
      {k, v} when not is_integer(v) -> {k, v}
      {_ip, prefix} = cidr when is_integer(prefix) and prefix in 0..32 -> {cidr, default_val}
      k -> {k, default_val}
    end)
  end

  defp encode_array_key(slot) when is_integer(slot) and slot >= 0 do
    {:ok, <<slot::little-unsigned-32>>}
  end

  defp encode_array_key(<<_::32>> = bin), do: {:ok, bin}
  defp encode_array_key(other), do: {:error, {:invalid_array_key, other}}

  defp encode_lpm_key(bin, %MapDef{key_size: ks}) when is_binary(bin) and byte_size(bin) == ks do
    {:ok, bin}
  end

  defp encode_lpm_key(entry, %MapDef{key_size: 260}) do
    BpfMap.encode_lpm_domain_key(entry)
  end

  defp encode_lpm_key(entry, %MapDef{key_type: {:lpm_bytes, _}}) do
    BpfMap.encode_lpm_domain_key(entry)
  end

  defp encode_lpm_key(<<prefix::little-32, _::binary-size(4)>> = bin, _m) when prefix in 0..32 do
    {:ok, bin}
  end

  defp encode_lpm_key(entry, _m), do: Packet.encode_lpm_key(entry)

  defp encode_hash_key(bin, key_size) when is_binary(bin) and byte_size(bin) == key_size do
    {:ok, bin}
  end

  defp encode_hash_key(entry, 4) do
    case Packet.parse_ipv4(entry) do
      {:ok, ip_bin} -> {:ok, ip_bin}
      {:error, _} -> encode_value_bin(entry, 4)
    end
  end

  defp encode_hash_key(val, key_size), do: encode_value_bin(val, key_size)

  defp encode_value_bin(bin, size) when is_binary(bin) and byte_size(bin) == size, do: {:ok, bin}

  defp encode_value_bin(val, size) when is_integer(val) and val >= 0 and size in [1, 2, 4, 8] do
    {:ok, <<val::little-unsigned-size(size * 8)>>}
  end

  defp encode_value_bin(val, size), do: {:error, {:invalid_map_value, val, size}}

  defp decode_scalar_bin(<<v::little-unsigned-64>>), do: v
  defp decode_scalar_bin(<<v::little-unsigned-32>>), do: v
  defp decode_scalar_bin(<<v::little-unsigned-16>>), do: v
  defp decode_scalar_bin(<<v::unsigned-8>>), do: v
  defp decode_scalar_bin(bin), do: bin

  defp normalize_opts(opts) when is_list(opts), do: opts
  defp normalize_opts(opts) when is_map(opts), do: Map.to_list(opts)

  defp extract_sim_state(opts) do
    opts
    |> Keyword.take([
      :maps,
      :ringbuf,
      :ringbuf_capacity,
      :drops,
      :sample_seq,
      :debug_trace,
      :debug_sample,
      :sample,
      :pid
    ])
    |> Map.new()
  end

  defp extract_test_run_opts(opts) do
    Keyword.take(opts, [:repeat, :data_out_size, :cpu])
  end
end
