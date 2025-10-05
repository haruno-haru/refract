defmodule Refract do
  @moduledoc """
  Refract: zero-clang pure-Elixir eBPF compilation,
  state-preserving atomic `BPF_LINK_UPDATE` hot-swapping, and zero-polling
  `enif_select` ring buffer streaming for Elixir/BEAM.

  Top-level public facade delegating to:
    * `Refract.Compiler.Pure` - zero-`clang` pure-Elixir eBPF ISA v3 + ELF64 + BTF compiler
    * `Refract.Server` - OTP GenServer managing object, link, ringbuf, and hot-swap lifecycle
    * `Refract.Map` - kernel BPF map operations, per-CPU maps, pinning, and FD reuse
    * `Refract.Link` - XDP, TCX, and tracepoint `bpf_link` attachment, pinning, and updates
    * `Refract.RingBuf` - zero-polling bounded and packed `enif_select` ring buffer consumer
    * `Refract.Telemetry` - `bpftool`-parity runtime stats and kernel ID enumeration

  When the optional `:refract_c` companion package is installed, `compile_c/2`,
  `compile_c_timed/2`, `ensure_vmlinux_h/1`, and `{:c, source}` /
  `{:c_source, source}` inputs automatically dispatch to `Refract.Compiler.C`.
  """

  alias Refract.Compiler
  alias Refract.Native
  alias Refract.Server
  alias Refract.Telemetry

  @c_compiler_mod Module.concat([__MODULE__, "Compiler", "C"])
  @missing_refract_c_error {:error,
                           {:missing_optional_package, :refract_c,
                            "add {:refract_c, ...} to your deps to compile C eBPF sources"}}

  @doc """
  Compiles C eBPF source via the optional `:refract_c` companion package.

  Returns `{:error, {:missing_optional_package, :refract_c, ...}}` when
  `:refract_c` is not installed.
  """
  def compile_c(c_source, opts \\ []) when is_binary(c_source) and is_list(opts) do
    dispatch_c_compiler(:compile, [c_source, opts])
  end

  @doc """
  Compiles C eBPF source and returns elapsed microseconds via the optional
  `:refract_c` companion package.

  Returns `{:error, {:missing_optional_package, :refract_c, ...}}` when
  `:refract_c` is not installed.
  """
  def compile_c_timed(c_source, opts \\ []) when is_binary(c_source) and is_list(opts) do
    dispatch_c_compiler(:compile_timed, [c_source, opts])
  end

  @doc """
  Ensures a cached kernel `vmlinux.h` header via the optional `:refract_c`
  companion package.

  Returns `{:error, {:missing_optional_package, :refract_c, ...}}` when
  `:refract_c` is not installed.
  """
  def ensure_vmlinux_h(opts \\ []) when is_list(opts) do
    dispatch_c_compiler(:ensure_vmlinux_h, [opts])
  end

  defdelegate compile_pure(spec), to: Compiler.Pure, as: :compile
  defdelegate compile_pure_timed(spec), to: Compiler.Pure, as: :compile_timed

  defdelegate start_link(opts), to: Server
  defdelegate start(opts), to: Server
  defdelegate status(server, timeout \\ 5_000), to: Server
  defdelegate hot_swap(server, source, opts \\ []), to: Server
  defdelegate stop(server, reason \\ :normal), to: Server
  defdelegate unpin_and_stop(server, reason \\ :normal), to: Server

  @doc """
  Compiles (if needed), loads, and attaches an eBPF program under a linked
  `Refract.Server`.

  `source` may be a compiled ELF binary, `{:elf, bin}`, `{:pure_spec, spec}`,
  `{:c, src}` / `{:c_source, src}` (requires optional `:refract_c`), or a
  keyword option list. `attach_spec` is `:none`, `{:xdp, ifname_or_index}`,
  `{:tcx, ifname_or_index, :ingress | :egress}`, or
  `{:tracepoint, category, name}`.
  """
  def attach(source, attach_spec, opts \\ []) when is_list(opts) do
    source_opts =
      case source do
        bin when is_binary(bin) -> [elf: bin]
        {:elf, bin} when is_binary(bin) -> [elf: bin]
        {:c, src} when is_binary(src) -> [c_source: src]
        {:c_source, src} when is_binary(src) -> [c_source: src]
        {:pure_spec, spec} when is_map(spec) -> [pure_spec: spec]
        kw when is_list(kw) -> kw
      end

    merged =
      source_opts
      |> Keyword.merge(opts)
      |> Keyword.put(:attach, attach_spec)

    case maybe_compile_c_before_start(merged) do
      {:ok, start_opts} -> Server.start_link(start_opts)
      {:error, _} = err -> err
    end
  end

  @doc """
  Opens an eBPF ELF64 binary in memory via `bpf_object__open_mem`.
  """
  def open_mem(elf_bin, opts \\ %{}) when is_binary(elf_bin) and is_map(opts) do
    Native.object_open_mem(elf_bin, opts)
  end

  @doc """
  Loads an opened eBPF object into the Linux kernel via `bpf_object__load`.
  """
  def load(object) do
    Native.object_load(object)
  end

  @doc """
  Explicitly closes an eBPF object resource.
  """
  def close(object) do
    Native.object_close(object)
  end

  defdelegate list_progs(), to: Telemetry, as: :list_prog_ids
  defdelegate list_links(), to: Telemetry, as: :list_link_ids
  defdelegate list_maps(), to: Telemetry, as: :list_map_ids

  @doc """
  Enables kernel `BPF_STATS_RUN_TIME` globally and returns an RAII guard handle.
  """
  defdelegate enable_stats(), to: Telemetry, as: :enable_runtime_stats

  @doc """
  Dynamically enables kernel `BPF_STATS_RUN_TIME` on a running `Refract.Server`
  without reloading the eBPF program.
  """
  def enable_stats(server) do
    Server.set_stats(server, true)
  end

  @doc """
  Disables kernel `BPF_STATS_RUN_TIME` either for a raw RAII stats guard handle
  or dynamically on a running `Refract.Server`.
  """
  def disable_stats(guard) when is_reference(guard) do
    Telemetry.disable_runtime_stats(guard)
  end

  def disable_stats(server) do
    Server.set_stats(server, false)
  end

  defp maybe_compile_c_before_start(opts) do
    c_src = opts[:c_source] || opts[:c]

    if is_nil(opts[:elf]) and is_binary(c_src) do
      compile_opts = Keyword.get(opts, :compile_opts, [])

      case compile_c(c_src, compile_opts) do
        {:ok, elf} ->
          cleaned =
            opts
            |> Keyword.delete(:c_source)
            |> Keyword.delete(:c)
            |> Keyword.put(:elf, elf)

          {:ok, cleaned}

        {:error, _} = err ->
          err
      end
    else
      {:ok, opts}
    end
  end

  defp dispatch_c_compiler(fun, args) do
    mod = @c_compiler_mod

    if Code.ensure_loaded?(mod) do
      apply(mod, fun, args)
    else
      @missing_refract_c_error
    end
  end
end
