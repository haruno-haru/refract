defmodule Refract.Server do
  @moduledoc """
  OTP GenServer owning a live eBPF object, link, optional `enif_select` ring
  buffer, and optional kernel runtime stats guard.

  Provides:
    * Zero-polling kernel ring buffer event delivery via `enif_select`
    * Transactional state-preserving atomic hot-swap (`Refract.Map.reuse_fd/3` +
      `Refract.Link.update_program/3`) with automatic rollback on verifier failure
    * Full `bpftool`-parity program, link, and map telemetry
    * Crash-safe automatic teardown via BEAM resource destructors and
      `ERL_NIF_SELECT_STOP`
  """

  use GenServer

  alias Refract.Compiler
  alias Refract.Link
  alias Refract.Map, as: BpfMap
  alias Refract.Native
  alias Refract.RingBuf
  alias Refract.Telemetry

  defstruct [
    :object,
    :link,
    :ringbuf,
    :ringbuf_map,
    :select_ref,
    :stats_guard,
    :program_name,
    :attach_spec,
    :maps,
    :on_event,
    :compile_opts,
    select_wakeups: 0,
    events_received: 0,
    swap_count: 0,
    last_wake_drain_us: nil
  ]

  @doc """
  Starts a linked `Refract.Server`.

  Options:
    * `:elf` | `:c_source` | `:pure_spec` - program source (required)
    * `:program` - program function name (defaults to first program in object)
    * `:attach` - `{:xdp, ifname_or_index}` | `{:tcx, ifname_or_index, :ingress | :egress}`
      | `{:tracepoint, category, name}` | `:none`
    * `:ringbuf_map` - optional ringbuf map name to stream via `enif_select`
    * `:on_event` - callback `fn(event_bin) -> any()` or `{pid, tag}`
    * `:enable_stats` - enable kernel `BPF_STATS_RUN_TIME` (default `true`)
    * `:reuse_maps` - map of `%{map_name => fd_or_source}` before load
    * `:open_opts` - map passed to `object_open_mem/2`
    * `:compile_opts` - keyword opts passed to `Refract.Compiler.C`
    * `:name` - optional GenServer registered name
  """
  def start_link(opts) when is_list(opts) do
    {gen_opts, init_opts} = Keyword.split(opts, [:name, :timeout, :debug, :spawn_opt])
    GenServer.start_link(__MODULE__, init_opts, gen_opts)
  end

  @doc """
  Starts an unlinked `Refract.Server`.
  """
  def start(opts) when is_list(opts) do
    {gen_opts, init_opts} = Keyword.split(opts, [:name, :timeout, :debug, :spawn_opt])
    GenServer.start(__MODULE__, init_opts, gen_opts)
  end

  @doc """
  Returns live program, link, map, ringbuf, and hot-swap telemetry.
  """
  def status(server, timeout \\ 5_000), do: GenServer.call(server, :status, timeout)

  @doc """
  Transactionally compiles, loads, reuses shared maps, and atomically swaps
  the running program on the active `bpf_link` via `BPF_LINK_UPDATE`.
  """
  def hot_swap(server, source, opts \\ []),
    do: GenServer.call(server, {:hot_swap, source, opts}, Keyword.get(opts, :timeout, 15_000))

  @doc """
  Looks up a map entry by binary key on the currently active object.
  """
  def map_lookup(server, map_name, key_bin),
    do: GenServer.call(server, {:map_lookup, map_name, key_bin})

  @doc """
  Updates a map entry on the currently active object.
  """
  def map_update(server, map_name, key_bin, val_bin, flags \\ 0),
    do: GenServer.call(server, {:map_update, map_name, key_bin, val_bin, flags})

  @doc """
  Deletes a map entry on the currently active object.
  """
  def map_delete(server, map_name, key_bin),
    do: GenServer.call(server, {:map_delete, map_name, key_bin})

  @doc """
  Batch-reads up to `max_entries` entries from a map on the active object.
  """
  def map_lookup_batch(server, map_name, batch_size \\ 64, max_entries \\ 1024),
    do: GenServer.call(server, {:map_lookup_batch, map_name, batch_size, max_entries})

  @doc """
  Stops the server and releases all owned kernel eBPF resources.
  """
  def stop(server, reason \\ :normal), do: GenServer.stop(server, reason)

  @impl true
  def init(opts) do
    compile_opts = Keyword.get(opts, :compile_opts, [])
    open_opts = Keyword.get(opts, :open_opts, %{})
    reuse_maps = Keyword.get(opts, :reuse_maps, %{})
    attach_spec = Keyword.get(opts, :attach, :none)
    ringbuf_map = Keyword.get(opts, :ringbuf_map)
    on_event = Keyword.get(opts, :on_event)
    enable_stats = Keyword.get(opts, :enable_stats, true)

    with {:ok, elf_bin, _compile_us} <- compile_source(opts, compile_opts),
         {:ok, %{object: obj, programs: progs, maps: maps}} <-
           Native.object_open_mem(elf_bin, open_opts) do
      case init_opened_object(
             obj,
             progs,
             maps,
             opts,
             reuse_maps,
             attach_spec,
             ringbuf_map,
             on_event,
             enable_stats,
             compile_opts
           ) do
        {:ok, state} ->
          {:ok, state}

        {:error, reason} ->
          Native.object_close(obj)
          {:stop, reason}
      end
    else
      {:error, reason} -> {:stop, reason}
    end
  end

  defp init_opened_object(
         obj,
         progs,
         maps,
         opts,
         reuse_maps,
         attach_spec,
         ringbuf_map,
         on_event,
         enable_stats,
         compile_opts
       ) do
    with :ok <- apply_map_reuse(obj, reuse_maps),
         :ok <- Native.object_load(obj),
         {:ok, prog_name} <- resolve_program_name(Keyword.get(opts, :program), progs),
         {:ok, link} <- Link.attach(obj, prog_name, attach_spec) do
      case init_ringbuf_and_stats(obj, ringbuf_map, enable_stats) do
        {:ok, rb, sel_ref, stats_guard} ->
          {:ok,
           %__MODULE__{
             object: obj,
             link: link,
             ringbuf: rb,
             ringbuf_map: ringbuf_map,
             select_ref: sel_ref,
             stats_guard: stats_guard,
             program_name: prog_name,
             attach_spec: attach_spec,
             maps: maps,
             on_event: on_event,
             compile_opts: compile_opts
           }}

        {:error, _} = err ->
          if link, do: Link.destroy(link)
          err
      end
    end
  end

  defp init_ringbuf_and_stats(obj, ringbuf_map, enable_stats) do
    with {:ok, rb, sel_ref} <- maybe_open_ringbuf(obj, ringbuf_map) do
      case maybe_enable_stats(enable_stats) do
        {:ok, stats_guard} ->
          {:ok, rb, sel_ref, stats_guard}

        {:error, _} = err ->
          if rb, do: RingBuf.close(rb)
          err
      end
    end
  end

  @impl true
  def handle_call(:status, _from, state) do
    prog_info =
      case Telemetry.prog_info(state.object, state.program_name) do
        {:ok, info} -> info
        {:error, _} = err -> err
      end

    link_info =
      if state.link do
        case Link.info(state.link) do
          {:ok, info} -> info
          {:error, _} = err -> err
        end
      else
        nil
      end

    map_infos =
      Enum.reduce(state.maps, %{}, fn mname, acc ->
        case BpfMap.info(state.object, mname) do
          {:ok, info} -> Map.put(acc, mname, info)
          {:error, _} -> acc
        end
      end)

    reply = %{
      program: prog_info,
      link: link_info,
      maps: map_infos,
      map_names: state.maps,
      ringbuf_active: state.ringbuf != nil,
      select_wakeups: state.select_wakeups,
      events_received: state.events_received,
      swap_count: state.swap_count,
      last_wake_drain_us: state.last_wake_drain_us
    }

    {:reply, {:ok, reply}, state}
  end

  def handle_call({:hot_swap, source, opts}, _from, state) do
    if is_nil(state.link) do
      {:reply, {:error, :no_active_link}, state}
    else
      do_hot_swap(source, opts, state)
    end
  end

  def handle_call({:map_lookup, map_name, key_bin}, _from, state) do
    {:reply, BpfMap.lookup(state.object, map_name, key_bin), state}
  end

  def handle_call({:map_update, map_name, key_bin, val_bin, flags}, _from, state) do
    {:reply, BpfMap.update(state.object, map_name, key_bin, val_bin, flags), state}
  end

  def handle_call({:map_delete, map_name, key_bin}, _from, state) do
    {:reply, BpfMap.delete(state.object, map_name, key_bin), state}
  end

  def handle_call({:map_lookup_batch, map_name, batch_size, max_entries}, _from, state) do
    {:reply, BpfMap.lookup_batch(state.object, map_name, batch_size, max_entries), state}
  end

  @impl true
  def handle_info({:select, rb, ref, :ready_input}, %{ringbuf: rb, select_ref: ref} = state) do
    t0 = System.monotonic_time(:microsecond)

    case RingBuf.consume(rb) do
      {:ok, events} ->
        drain_us = System.monotonic_time(:microsecond) - t0
        dispatch_events(state.on_event, events)

        new_ref = make_ref()

        case RingBuf.select(rb, new_ref) do
          :ok ->
            {:noreply,
             %{
               state
               | select_ref: new_ref,
                 select_wakeups: state.select_wakeups + 1,
                 events_received: state.events_received + length(events),
                 last_wake_drain_us: drain_us
             }}

          {:error, :closed} ->
            {:noreply, %{state | select_ref: nil}}
        end

      {:error, :closed} ->
        {:noreply, %{state | select_ref: nil}}
    end
  end

  def handle_info(_msg, state), do: {:noreply, state}

  @impl true
  def terminate(_reason, state) do
    if state.ringbuf, do: RingBuf.close(state.ringbuf)
    if state.link, do: Link.destroy(state.link)
    if state.object, do: Native.object_close(state.object)
    if state.stats_guard, do: Telemetry.disable_runtime_stats(state.stats_guard)
    :ok
  end

  # ==================== Helpers ====================

  defp do_hot_swap(source, opts, state) do
    t_total = System.monotonic_time(:microsecond)
    compile_opts = Keyword.get(opts, :compile_opts, state.compile_opts)
    open_opts = Keyword.get(opts, :open_opts, %{})
    requested_prog = Keyword.get(opts, :program)

    old_prog_id =
      case Telemetry.prog_info(state.object, state.program_name) do
        {:ok, %{id: id}} -> id
        _ -> nil
      end

    with {:ok, elf_bin, compile_us} <- compile_source(normalize_source(source), compile_opts),
         t_swap = System.monotonic_time(:microsecond),
         {:ok, %{object: new_obj, programs: new_progs, maps: new_maps}} <-
           Native.object_open_mem(elf_bin, open_opts) do
      reuse_map = build_hot_swap_reuse(state, new_maps, opts)

      case load_and_swap_object(state.link, new_obj, new_progs, requested_prog, reuse_map) do
        {:ok, new_prog_name, link_update_us} ->
          swap_us = System.monotonic_time(:microsecond) - t_swap
          total_us = System.monotonic_time(:microsecond) - t_total

          Native.object_close(state.object)

          {:ok, new_prog_info} = Telemetry.prog_info(new_obj, new_prog_name)
          {:ok, link_info} = Link.info(state.link)

          new_state = %{
            state
            | object: new_obj,
              program_name: new_prog_name,
              maps: new_maps,
              swap_count: state.swap_count + 1
          }

          meta = %{
            compile_us: compile_us,
            swap_us: swap_us,
            link_update_us: link_update_us,
            total_us: total_us,
            reused_maps: Map.keys(reuse_map),
            old_prog_id: old_prog_id,
            new_prog_id: new_prog_info.id,
            link_id: link_info.id
          }

          {:reply, {:ok, meta}, new_state}

        {:error, _} = err ->
          # Transactional rollback: close failed candidate immediately; old link stays live
          Native.object_close(new_obj)
          {:reply, err, state}
      end
    else
      {:error, _} = err ->
        {:reply, err, state}
    end
  end

  defp load_and_swap_object(link, new_obj, new_progs, requested_prog, reuse_map) do
    with :ok <- apply_map_reuse(new_obj, reuse_map),
         :ok <- Native.object_load(new_obj),
         {:ok, new_prog_name} <- resolve_program_name(requested_prog, new_progs),
         t_link0 = System.monotonic_time(:microsecond),
         :ok <- Link.update_program(link, new_obj, new_prog_name) do
      {:ok, new_prog_name, System.monotonic_time(:microsecond) - t_link0}
    end
  end

  defp normalize_source(bin) when is_binary(bin), do: [elf: bin]
  defp normalize_source({:elf, bin}) when is_binary(bin), do: [elf: bin]
  defp normalize_source({:c_source, src}) when is_binary(src), do: [c_source: src]
  defp normalize_source({:pure_spec, spec}) when is_map(spec), do: [pure_spec: spec]
  defp normalize_source(opts) when is_list(opts), do: opts

  defp compile_source(opts, compile_opts) do
    cond do
      is_binary(opts[:elf]) ->
        {:ok, opts[:elf], 0}

      is_binary(opts[:c_source]) ->
        Compiler.C.compile_timed(opts[:c_source], compile_opts)

      is_map(opts[:pure_spec]) ->
        Compiler.Pure.compile_timed(opts[:pure_spec])

      true ->
        {:error, :missing_program_source}
    end
  end

  defp resolve_program_name(nil, [first | _]), do: {:ok, first}
  defp resolve_program_name(nil, []), do: {:error, :no_programs_in_object}

  defp resolve_program_name(name, progs) when is_binary(name) do
    if name in progs, do: {:ok, name}, else: {:error, {:program_not_found, name}}
  end

  defp maybe_open_ringbuf(_obj, nil), do: {:ok, nil, nil}

  defp maybe_open_ringbuf(obj, map_name) when is_binary(map_name) do
    with {:ok, rb} <- RingBuf.open(obj, map_name) do
      ref = make_ref()

      case RingBuf.select(rb, ref) do
        :ok ->
          {:ok, rb, ref}

        {:error, _} = err ->
          RingBuf.close(rb)
          err
      end
    end
  end

  defp maybe_enable_stats(false), do: {:ok, nil}
  defp maybe_enable_stats(true), do: Telemetry.enable_runtime_stats()

  defp apply_map_reuse(_obj, reuse_maps) when map_size(reuse_maps) == 0, do: :ok

  defp apply_map_reuse(obj, reuse_maps) do
    Enum.reduce_while(reuse_maps, :ok, fn {map_name, source}, :ok ->
      case BpfMap.reuse_fd(obj, map_name, source) do
        :ok -> {:cont, :ok}
        {:error, _} = err -> {:halt, err}
      end
    end)
  end

  defp build_hot_swap_reuse(state, new_maps, opts) do
    case Keyword.fetch(opts, :reuse_maps) do
      {:ok, explicit} when is_map(explicit) ->
        explicit

      :error ->
        if Keyword.get(opts, :auto_reuse_maps, true) do
          old_set = MapSet.new(state.maps)

          new_maps
          |> Enum.filter(fn mname ->
            MapSet.member?(old_set, mname) and not internal_data_map?(mname)
          end)
          |> Enum.reduce(%{}, fn mname, acc ->
            source =
              if mname == state.ringbuf_map and state.ringbuf != nil do
                state.ringbuf
              else
                {state.object, mname}
              end

            Map.put(acc, mname, source)
          end)
        else
          %{}
        end
    end
  end

  defp internal_data_map?(name) do
    String.contains?(name, ".rodata") or
      String.contains?(name, ".bss") or
      String.contains?(name, ".data")
  end

  defp dispatch_events(_handler, []), do: :ok
  defp dispatch_events(nil, _events), do: :ok

  defp dispatch_events(fun, events) when is_function(fun, 1) do
    Enum.each(events, fun)
  end

  defp dispatch_events({pid, tag}, events) when is_pid(pid) do
    send(pid, {tag, events})
  end
end
