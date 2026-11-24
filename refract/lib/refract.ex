defmodule Refract do
  @moduledoc """
  Refract: zero-clang pure-Elixir eBPF compilation,
  compile-time fused `Refract.Plug` pipelines, state-preserving atomic
  `BPF_LINK_UPDATE` hot-swapping, and zero-polling `enif_select` ring buffer
  streaming for Elixir/BEAM.

  Use `use Refract` inside an Elixir module to declare shared maps and hook
  blocks (`xdp`, `tcx`, `trace`) that AOT-compile into a single little-endian
  `bpfel` ELF64 object embedded directly into `.beam` on both macOS and Linux.

  Top-level public facade delegating to:
    * `Refract.DSL` - unified `use Refract` macro DSL and AOT ELF embedding
    * `Refract.IR` - typed multi-program IR, static safety checker, and header analysis
    * `Refract.Plug` - compile-time fused eBPF plug behaviour and built-in `Refract.Plugs.*`
    * `Refract.Compiler.Pure` - zero-`clang` pure-Elixir eBPF ISA v3 + ELF64 + BTF compiler
    * `Refract.Sim` & `Refract.Packet` - cross-platform macOS/Linux IR simulator and packet builders
    * `Refract.Test` & `Refract.TestRun` - dual-mode simulator + Linux `BPF_PROG_TEST_RUN` harness
    * `Refract.Schema` & `Refract.Migration` - packed binary codecs and live map schema migration
    * `Refract.Probe` - Linux kernel version, BTF/JIT, privilege, and feature probing
    * `Refract.Disasm` & `Refract.Diagnostics` - eBPF ISA disassembler and source-mapped verifier errors
    * `Refract.Server` - OTP GenServer managing object, links, ringbuf, debug tracing, and hot-swap
    * `Refract.Map` - kernel BPF map operations, per-CPU maps, LPM tries, pinning, and FD reuse
    * `Refract.Link` - XDP, TCX, and tracepoint `bpf_link` attachment, pinning, and updates
    * `Refract.RingBuf` - zero-polling bounded and packed `enif_select` ring buffer consumer
    * `Refract.Telemetry` - `bpftool`-parity runtime stats, bytecode dump, and kernel ID enumeration

  When the optional `:refract_c` companion package is installed, `compile_c/2`,
  `compile_c_timed/2`, `ensure_vmlinux_h/1`, and `{:c, source}` /
  `{:c_source, source}` inputs automatically dispatch to `Refract.Compiler.C`.
  """

  alias Refract.Compiler
  alias Refract.Diagnostics
  alias Refract.Disasm
  alias Refract.DSL
  alias Refract.Globals
  alias Refract.IR
  alias Refract.IR.Op
  alias Refract.IR.Program
  alias Refract.Link
  alias Refract.Map, as: BpfMap
  alias Refract.Native
  alias Refract.Plug, as: BpfPlug
  alias Refract.Probe
  alias Refract.Server
  alias Refract.Sim
  alias Refract.Supervisor, as: BpfSupervisor
  alias Refract.Target
  alias Refract.Telemetry
  alias Refract.Test, as: BpfTest
  alias Refract.TestRun

  @c_compiler_mod Module.concat([__MODULE__, "Compiler", "C"])
  @missing_refract_c_error {:error,
                            {:missing_optional_package, :refract_c,
                             "add {:refract_c, ...} to your deps to compile C eBPF sources"}}

  defmacro __using__(opts \\ []) do
    quote do
      use Refract.DSL, unquote(opts)
    end
  end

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
  defdelegate compile_ir(ir_module, opts \\ []), to: Compiler.Pure
  defdelegate disasm(input, opts \\ []), to: Disasm
  defdelegate format_verifier_error(verifier_log, source_map, opts \\ []), to: Diagnostics
  defdelegate simulate(module_or_ir, hook_name, packet_bin, state \\ %{}), to: Sim, as: :run

  @doc """
  Dynamically fuses and compiles a runtime list of `Refract.Plug` specifications
  (`PlugMod` or `{PlugMod, opts}`) into an ELF64 binary, validated IR, and
  instruction source map in sub-millisecond time with zero `clang`.

  Options:
    * `:hook` - `:xdp` (default), `{:tcx, :ingress | :egress}`, or
      `{:tracepoint, "category/name"}`
    * `:name` - program atom name (default `:pipeline`)
    * `:prog_name` - ELF function symbol name
    * `:default` - fallback action (default `:pass`)
    * `:maps` - explicit list of `%Refract.IR.MapDef{}`
    * `:license` - ELF license string (default `"GPL"`)
    * `:debug_trace` - enable per-plug debug RingBuf tracing (default `false`)
    * `:sample` - debug trace sampling interval (default `1`)
  """
  def compile_pipeline(plugs, opts \\ []) when is_list(plugs) and is_list(opts) do
    hook = Keyword.get(opts, :hook, :xdp)
    name = Keyword.get(opts, :name, :pipeline)
    default_action = Keyword.get(opts, :default, :pass)
    license = Keyword.get(opts, :license, "GPL")
    declared_maps = Keyword.get(opts, :maps, [])

    {plug_maps, ops} =
      Enum.reduce(plugs, {[], []}, fn entry, {m_acc, o_acc} ->
        {plug_mod, plug_opts} =
          case entry do
            {mod, o} when is_atom(mod) and is_list(o) -> {mod, o}
            mod when is_atom(mod) -> {mod, []}
          end

        {pm, po} = BpfPlug.expand(plug_mod, plug_opts)
        {m_acc ++ pm, o_acc ++ po}
      end)

    inferred_maps = infer_referenced_maps(ops)
    maps = DSL.merge_maps(declared_maps, plug_maps ++ inferred_maps)

    meta =
      %{}
      |> then(fn m ->
        if Keyword.get(opts, :filter_pids, false), do: Map.put(m, :filter_pids, true), else: m
      end)
      |> then(fn m ->
        case Keyword.get(opts, :pids) do
          nil ->
            m

          single when is_integer(single) ->
            m |> Map.put(:filter_pids, true) |> Map.put(:pids, [single])

          list when is_list(list) ->
            m |> Map.put(:filter_pids, true) |> Map.put(:pids, list)

          other ->
            Map.put(m, :pids, other)
        end
      end)

    prog = %Program{
      name: name,
      c_name: Keyword.get(opts, :prog_name, IR.default_c_name(hook, name)),
      hook: hook,
      section: Keyword.get(opts, :section, IR.section_for_hook(hook)),
      ops: ops,
      default_action: default_action,
      meta: meta
    }

    ir_module = %IR.Module{
      module: Keyword.get(opts, :module),
      license: license,
      maps: maps,
      programs: [prog]
    }

    compile_opts =
      Keyword.take(opts, [
        :debug_trace,
        :sample,
        :ringbuf_kb,
        :max_stack_bytes,
        :max_instructions,
        :max_branches
      ])

    Compiler.Pure.compile_ir(ir_module, compile_opts)
  end

  @doc """
  Returns a structured inspection summary of a `use Refract` module,
  `%Refract.IR.Module{}`, or compiled result map for `IEx` introspection.
  """
  def inspect_ir(mod) when is_atom(mod) do
    Code.ensure_loaded!(mod)

    if function_exported?(mod, :__refract__, 1) do
      inspect_ir(mod.__refract__(:ir))
    else
      raise ArgumentError, "module #{inspect(mod)} does not use Refract"
    end
  end

  def inspect_ir(%{ir: %IR.Module{} = ir}), do: inspect_ir(ir)

  def inspect_ir(%IR.Module{} = ir) do
    ir = IR.normalize(ir)

    %{
      module: ir.module,
      license: ir.license,
      maps:
        Enum.map(ir.maps, fn m ->
          %{
            id: m.id,
            name: m.name,
            kind: m.kind,
            key_size: m.key_size,
            value_size: m.value_size,
            max_entries: m.max_entries,
            map_flags: m.map_flags,
            hidden: m.hidden
          }
        end),
      programs:
        Enum.map(ir.programs, fn p ->
          %{
            name: p.name,
            c_name: p.c_name,
            hook: p.hook,
            section: p.section,
            default_action: p.default_action,
            headers: IR.analyze_headers(p),
            stack_bytes: IR.stack_bytes(p, ir),
            budget: IR.estimate_budget(p, ir),
            ops: Enum.map(p.ops, &summarize_op/1)
          }
        end)
    }
  end

  defdelegate start_link(opts), to: Server
  defdelegate start(opts), to: Server
  defdelegate status(server, timeout \\ 5_000), to: Server
  defdelegate hot_swap(server, source, opts \\ []), to: Server
  defdelegate debug(server, opts \\ []), to: Server
  defdelegate undebug(server), to: Server
  defdelegate stop(server, reason \\ :normal), to: Server
  defdelegate unpin_and_stop(server, reason \\ :normal), to: Server
  defdelegate probe(), to: Probe, as: :capabilities

  @doc """
  Executes a test packet against either a loaded kernel object (`Refract.TestRun`)
  or a `use Refract` module / `%Refract.IR.Module{}` (`Refract.Test`).
  """
  def test_run(target, hook_or_prog, data_in, opts \\ [])

  def test_run(object, prog_name, data_in, opts)
      when is_reference(object) and is_binary(prog_name) and is_binary(data_in) do
    TestRun.run(object, prog_name, data_in, opts)
  end

  def test_run(module_or_ir, hook_name, packet_bin, opts) when is_binary(packet_bin) do
    BpfTest.run(module_or_ir, hook_name, packet_bin, opts)
  end

  @doc """
  Reads and decodes a BTF-described global variable from a loaded object or
  running `Refract.Server`.

      {:ok, true} = Refract.get_global(srv, :enabled)
  """
  def get_global(object, name) when is_reference(object), do: Globals.get_global(object, name)
  def get_global(server, name), do: Server.get_global(server, name)

  @doc """
  Reads and decodes all BTF-described global variables from a loaded object or
  running `Refract.Server`.

      {:ok, %{"enabled" => true}} = Refract.get_globals(srv)
  """
  def get_globals(object) when is_reference(object), do: Globals.get_globals(object)
  def get_globals(server), do: Server.get_globals(server)

  @doc """
  Updates a mutable (`.data` or `.bss`) global variable on a loaded object or
  running `Refract.Server`. Rejects `.rodata` writes with
  `{:error, {:readonly_global, name, hint}}`.

      :ok = Refract.put_global(srv, :enabled, false)
  """
  def put_global(object, name, value) when is_reference(object),
    do: Globals.put_global(object, name, value)

  def put_global(server, name, value),
    do: Server.put_global(server, name, value)

  @doc """
  Inserts a program into a `BPF_MAP_TYPE_PROG_ARRAY` slot on an object or
  running `Refract.Server`.

      :ok = Refract.map_put_prog(srv, "jump_table", 0, "tail_handler")
  """
  def map_put_prog(object, map_name, slot, prog_ref) when is_reference(object),
    do: BpfMap.put_prog(object, to_string(map_name), slot, prog_ref)

  def map_put_prog(server, map_name, slot, prog_ref),
    do: Server.map_put_prog(server, map_name, slot, prog_ref)

  @doc """
  Deletes a program entry from a `BPF_MAP_TYPE_PROG_ARRAY` slot.

      :ok = Refract.map_delete_prog(srv, "jump_table", 0)
  """
  def map_delete_prog(object, map_name, slot) when is_reference(object),
    do: BpfMap.delete_prog(object, to_string(map_name), slot)

  def map_delete_prog(server, map_name, slot),
    do: Server.map_delete_prog(server, map_name, slot)

  @doc """
  Reads the kernel program ID stored in a `BPF_MAP_TYPE_PROG_ARRAY` slot.

      {:ok, prog_id} = Refract.map_lookup_prog_id(srv, "jump_table", 0)
  """
  def map_lookup_prog_id(object, map_name, slot) when is_reference(object),
    do: BpfMap.lookup_prog_id(object, to_string(map_name), slot)

  def map_lookup_prog_id(server, map_name, slot),
    do: Server.map_lookup_prog_id(server, map_name, slot)

  @doc """
  Inserts an exact (`"evil.example.com"`) or wildcard (`"*.blocked.org"`) FQDN
  rule into a reversed-FQDN `LPM_TRIE` map.

      :ok = Refract.map_put_domain(srv, "blocked_domains", "*.blocked.org")
  """
  def map_put_domain(target, map_name, domain, val \\ <<1::little-32>>, flags \\ :any)

  def map_put_domain(object, map_name, domain, val, flags) when is_reference(object),
    do: BpfMap.put_domain(object, to_string(map_name), domain, val, flags)

  def map_put_domain(server, map_name, domain, val, flags),
    do: Server.map_put_domain(server, map_name, domain, val, flags)

  @doc """
  Deletes an exact or wildcard FQDN rule from a reversed-FQDN `LPM_TRIE` map.

      :ok = Refract.map_delete_domain(srv, "blocked_domains", "*.blocked.org")
  """
  def map_delete_domain(object, map_name, domain) when is_reference(object),
    do: BpfMap.delete_domain(object, to_string(map_name), domain)

  def map_delete_domain(server, map_name, domain),
    do: Server.map_delete_domain(server, map_name, domain)

  @doc """
  Returns the loaded kernel program file descriptor for an object or running
  `Refract.Server`.

      {:ok, fd} = Refract.prog_fd(srv, "xdp_main")
  """
  def prog_fd(object_or_server, prog_or_hook \\ nil)

  def prog_fd(object, prog_name) when is_reference(object) and is_binary(prog_name),
    do: Native.prog_fd(object, prog_name)

  def prog_fd(server, prog_or_hook),
    do: Server.prog_fd(server, prog_or_hook)

  @doc """
  Reads output from an attached BPF iterator link (`iter/`) via
  `bpf_iter_create`.

      {:ok, data} = Refract.read_iter(srv, max_bytes: 1_048_576)
  """
  def read_iter(link_or_server, opts \\ [])

  def read_iter(link, opts) when is_reference(link) and is_list(opts),
    do: Link.read_iter(link, opts)

  def read_iter(server, opts) when is_list(opts),
    do: Server.read_iter(server, opts)

  @doc """
  Dumps kernel `xlated` and `jited` bytecode for a loaded eBPF object and
  program name (`Refract.Telemetry.prog_dump/2`), or from a running
  `Refract.Server` (`Refract.Server.prog_dump/2`).
  """
  def prog_dump(object_or_server, prog_or_hook \\ nil)

  def prog_dump(object, prog_name) when is_reference(object) and is_binary(prog_name) do
    Telemetry.prog_dump(object, prog_name)
  end

  def prog_dump(server, prog_or_hook) do
    Server.prog_dump(server, prog_or_hook)
  end

  @doc """
  Starts a linked `Refract.Supervisor` supervising a list of policy child specs.

  Accepts standard OTP child specs (`{MyPolicy, target: ...}`) as well as
  concise target shorthands (`{MyPolicy, {:xdp, "eth0"}}`,
  `{MyPolicy, {:cgroup, "/sys/fs/cgroup/app"}}`, `{MyPolicy, {:systemd, "app.service"}}`).

  Call `Refract.detach/1` on the returned supervisor PID to stop all children
  and automatically detach every unpinned kernel link.
  """
  def attach(children) when is_list(children) do
    BpfSupervisor.start_link(children, [])
  end

  @doc """
  Attaches either:
    * A list of supervised policy children with supervisor options
      (`Refract.attach(children, strategy: :one_for_one, name: MySup)`)
    * A single policy/source to one target, a list of targets (starts a
      `Refract.Supervisor` running one worker per target), or a keyword/map of
      named hooks for a multi-hook module (starts one `Refract.Server`)
  """
  def attach(children, sup_opts) when is_list(children) and is_list(sup_opts) do
    if supervisor_children?(children) and supervisor_opts?(sup_opts) do
      BpfSupervisor.start_link(children, sup_opts)
    else
      attach(children, sup_opts, [])
    end
  end

  def attach(source, attach_spec) do
    attach(source, attach_spec, [])
  end

  @doc """
  Compiles (if needed), loads, and attaches an eBPF policy or program.

  `source` may be a `use Refract` module, a `%Refract.IR.Module{}`, a compiled
  ELF binary, `{:elf, bin}`, `{:pure_spec, spec}`, `{:c, src}` /
  `{:c_source, src}` (requires optional `:refract_c`), or a keyword option list.

  `attach_spec` may be:
    * `:none`
    * `{:xdp, ifname_or_index}` or `{:xdp, ifname_or_index, xdp_opts}`
    * `{:tcx, ifname_or_index, :ingress | :egress}` or with `tcx_opts`
    * `{:cgroup, cgroup_path}`
    * `{:systemd, unit_name}` (resolves unified cgroup v2 path)
    * `{:pid, os_pid}` (resolves unified cgroup v2 path)
    * `{:tracepoint, category, name}` or `{:tracepoint, category, name, opts}`
    * A list of multiple targets (`[{:systemd, "a.service"}, {:systemd, "b.service"}]`),
      starting a linked `Refract.Supervisor` with one isolated worker per target
    * A keyword list or map of named hooks for one multi-hook module
      (`[ingress: {:xdp, "veth0"}, egress: {:cgroup, "/sys/fs/cgroup/app"}]`),
      starting one `Refract.Server` sharing a single kernel object and maps
  """
  def attach(source, attach_spec, opts) when is_list(opts) do
    if Target.target_list?(attach_spec) do
      attach_target_list(source, attach_spec, opts)
    else
      attach_single_server(source, attach_spec, opts)
    end
  end

  @doc """
  Detaches a running policy server or `Refract.Supervisor` cleanly.

  Stops the target process (or supervisor tree in reverse child order),
  immediately detaching every unpinned kernel `bpf_link`.
  """
  def detach(pid_or_name, reason \\ :normal) do
    if BpfSupervisor.supervisor_process?(pid_or_name) do
      BpfSupervisor.stop(pid_or_name, reason)
    else
      Server.stop(pid_or_name, reason)
    end
  end

  defp attach_target_list(source, targets, opts) do
    {sup_opts, worker_opts} = Keyword.split(opts, [:name, :strategy, :max_restarts, :max_seconds])

    children =
      Enum.map(targets, fn target ->
        case source do
          mod when is_atom(mod) ->
            Code.ensure_loaded!(mod)

            if function_exported?(mod, :__refract__, 1) do
              {mod, Keyword.put(worker_opts, :target, target)}
            else
              raise ArgumentError, "module #{inspect(mod)} does not use Refract"
            end

          other ->
            %{
              id: {__MODULE__, target},
              start: {__MODULE__, :attach, [other, target, worker_opts]},
              type: :worker,
              restart: :permanent,
              shutdown: 5_000
            }
        end
      end)

    BpfSupervisor.start_link(children, sup_opts)
  end

  defp attach_single_server(source, attach_spec, opts) do
    source_opts =
      case source do
        mod when is_atom(mod) ->
          Code.ensure_loaded!(mod)

          if function_exported?(mod, :__refract__, 1) do
            [module: mod]
          else
            raise ArgumentError, "module #{inspect(mod)} does not use Refract"
          end

        %IR.Module{} = ir ->
          [ir: ir]

        %{elf: bin} = compiled when is_binary(bin) ->
          [
            elf: bin,
            ir: Map.get(compiled, :ir),
            source_map: Map.get(compiled, :source_map, %{})
          ]

        bin when is_binary(bin) ->
          [elf: bin]

        {:elf, bin} when is_binary(bin) ->
          [elf: bin]

        {:c, src} when is_binary(src) ->
          [c_source: src]

        {:c_source, src} when is_binary(src) ->
          [c_source: src]

        {:pure_spec, spec} when is_map(spec) ->
          [pure_spec: spec]

        kw when is_list(kw) ->
          kw
      end

    merged =
      source_opts
      |> Keyword.merge(opts)
      |> put_attach_or_hooks(attach_spec)

    case maybe_compile_c_before_start(merged) do
      {:ok, start_opts} -> Server.start_link(start_opts)
      {:error, _} = err -> err
    end
  end

  defp supervisor_children?([]), do: true

  defp supervisor_children?(list) when is_list(list) do
    Enum.all?(list, fn
      %{id: _, start: _} ->
        true

      {mod, _arg} when is_atom(mod) ->
        Code.ensure_loaded?(mod) and function_exported?(mod, :child_spec, 1)

      {mod, _target, opts} when is_atom(mod) and is_list(opts) ->
        Code.ensure_loaded?(mod) and function_exported?(mod, :child_spec, 1)

      mod when is_atom(mod) ->
        Code.ensure_loaded?(mod) and function_exported?(mod, :child_spec, 1)

      _ ->
        false
    end)
  end

  defp supervisor_opts?([]), do: true

  defp supervisor_opts?(opts) when is_list(opts) do
    Keyword.keyword?(opts) and
      not Target.named_hooks?(opts) and
      not Target.target_list?(opts) and
      Enum.all?(opts, fn {k, _} -> k in [:name, :strategy, :max_restarts, :max_seconds] end)
  end

  defp put_attach_or_hooks(opts, hooks) when is_list(hooks) or is_map(hooks) do
    Keyword.put(opts, :hooks, hooks)
  end

  defp put_attach_or_hooks(opts, attach_spec) do
    Keyword.put(opts, :attach, attach_spec)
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

  defp summarize_op(%Op{op: :scope, args: args} = op) do
    inner = args |> Map.get(:ops, []) |> Enum.map(&summarize_op/1)

    %{
      plug_id: op.plug_id,
      plug: op.plug,
      op: op.op,
      args: Map.put(args, :ops, inner),
      file: op.file,
      line: op.line,
      desc: op.desc
    }
  end

  defp summarize_op(%Op{} = op) do
    %{
      plug_id: op.plug_id,
      plug: op.plug,
      op: op.op,
      args: op.args,
      file: op.file,
      line: op.line,
      desc: op.desc
    }
  end

  defp infer_referenced_maps(ops) do
    ops
    |> IR.flatten_ops()
    |> Enum.flat_map(fn %Op{op: op, args: args} ->
      cnt =
        case Map.get(args, :count) do
          id when is_atom(id) and not is_nil(id) -> [IR.counter_map(id)]
          _ -> []
        end

      rb =
        case Map.get(args, :emit) || if(op == :emit_ringbuf, do: Map.get(args, :stream)) do
          id when is_atom(id) and not is_nil(id) -> [IR.stream_map(id)]
          _ -> []
        end

      bl =
        cond do
          op == :blocklist_lookup and is_atom(args.map) ->
            [IR.blocklist_map(args.map, type: :lpm_ipv4)]

          op == :tls_sni and is_atom(args.map) ->
            [IR.blocklist_map(args.map, type: :lpm_domain)]

          true ->
            []
        end

      cnt ++ rb ++ bl
    end)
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
