defmodule Refract do
  @moduledoc """
  Refract: live-compiled, state-preserving, atomically
  hot-swappable eBPF runtime for Elixir/BEAM.

  Top-level public facade delegating to:
    * `Refract.Compiler.C` - in-memory CO-RE C compilation via `memfd` + `clang`
    * `Refract.Compiler.Pure` - zero-`clang` pure-Elixir eBPF ISA v3 + ELF64 + BTF compiler
    * `Refract.Server` - OTP GenServer managing object, link, ringbuf, and hot-swap lifecycle
    * `Refract.Map` - kernel BPF map operations and FD reuse
    * `Refract.Link` - XDP, TCX, and tracepoint `bpf_link` attachment and updates
    * `Refract.RingBuf` - zero-polling `enif_select` ring buffer consumer
    * `Refract.Telemetry` - `bpftool`-parity runtime stats and kernel ID enumeration
  """

  alias Refract.Compiler
  alias Refract.Native
  alias Refract.Server
  alias Refract.Telemetry

  defdelegate compile_c(c_source, opts \\ []), to: Compiler.C, as: :compile
  defdelegate compile_c_timed(c_source, opts \\ []), to: Compiler.C, as: :compile_timed
  defdelegate ensure_vmlinux_h(opts \\ []), to: Compiler.C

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

  `source` may be a compiled ELF binary, `{:elf, bin}`, `{:c_source, src}`,
  `{:pure_spec, spec}`, or a keyword option list. `attach_spec` is `:none`,
  `{:xdp, ifname_or_index}`, `{:tcx, ifname_or_index, :ingress | :egress}`,
  or `{:tracepoint, category, name}`.
  """
  def attach(source, attach_spec, opts \\ []) when is_list(opts) do
    source_opts =
      case source do
        bin when is_binary(bin) -> [elf: bin]
        {:elf, bin} when is_binary(bin) -> [elf: bin]
        {:c_source, src} when is_binary(src) -> [c_source: src]
        {:pure_spec, spec} when is_map(spec) -> [pure_spec: spec]
        kw when is_list(kw) -> kw
      end

    source_opts
    |> Keyword.merge(opts)
    |> Keyword.put(:attach, attach_spec)
    |> Server.start_link()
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
end
