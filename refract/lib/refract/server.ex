defmodule Refract.Server do
  @moduledoc """
  OTP GenServer owning a live eBPF object, single or multi-hook `bpf_link`
  attachments, optional `enif_select` ring buffer streaming, live zero-downtime
  debug tracing, transactional map migration, and optional kernel runtime stats.

  Provides:
    * Single-hook (`attach:`) and multi-hook (`hooks:`) lifecycle over one
      shared eBPF `Object` (e.g. `xdp :ingress` + `tcx :egress` sharing maps)
    * Automatic source-mapped verifier diagnostics (`Refract.Diagnostics`)
      whenever a `source_map` or `use Refract` module is present
    * Zero-polling kernel ring buffer event delivery via `enif_select` with
      bounded draining (`:list` or `:packed` mode), cooperative BEAM scheduler
      yielding under overload, and non-silent `ringbuf_drops` inspection
    * Transactional state-preserving atomic hot-swap (`Refract.Map.reuse_fd/3` +
      `Refract.Link.update_program/3`) with optional `Refract.Migration` schema
      migration and automatic rollback on failure
    * Live zero-downtime `debug/2` and `undebug/1` switching to per-plug
      RingBuf tracing and back to zero-overhead production bytecode while
      reusing all live production maps
    * Optional `/sys/fs/bpf` pinning and zero-packet-drop crash/restart takeover
    * Dynamic runtime toggling of `BPF_STATS_RUN_TIME` (`enable_stats: false`
      by default)
  """

  use GenServer

  alias Refract.Compiler
  alias Refract.Diagnostics
  alias Refract.Globals
  alias Refract.IR
  alias Refract.IR.MapDef
  alias Refract.IR.Program
  alias Refract.Link
  alias Refract.Map, as: BpfMap
  alias Refract.Migration
  alias Refract.Native
  alias Refract.Packet
  alias Refract.Probe
  alias Refract.RingBuf
  alias Refract.Schema
  alias Refract.Target
  alias Refract.Telemetry

  @default_ringbuf_max_events 512
  @default_ringbuf_max_bytes 262_144
  @drop_counter_prefix "__refract_rb_drops_"
  @debug_ringbuf_name "__refract_debug_rb"
  @valid_swap_strategies [:atomic, :overlap, :replace, :auto]

  defstruct [
    :object,
    :link,
    :ringbuf,
    :ringbuf_map,
    :select_ref,
    :drain_ref,
    :stats_guard,
    :program_name,
    :attach_spec,
    :maps,
    :on_event,
    :compile_opts,
    :pin_dir,
    :pinned_link_path,
    :module,
    :elf,
    :ir,
    :map_specs,
    :debug_ringbuf,
    :debug_select_ref,
    :debug_drain_ref,
    :debug_on_event,
    :prod_elf,
    :prod_ir,
    :prod_map_specs,
    :pids,
    programs: [],
    internal_maps: MapSet.new(),
    globals: %{},
    autoload: :all,
    prog_arrays: %{},
    swap_strategy: :atomic,
    links: %{},
    multi_hook: false,
    source_map: %{},
    prod_source_map: %{},
    debug_active: false,
    debug_sample: 1,
    debug_plug_lookup: %{},
    debug_events_received: 0,
    pinned_maps: %{},
    adopted: false,
    ringbuf_max_events: @default_ringbuf_max_events,
    ringbuf_max_bytes: @default_ringbuf_max_bytes,
    ringbuf_mode: :list,
    select_wakeups: 0,
    drain_yields: 0,
    events_received: 0,
    swap_count: 0,
    last_wake_drain_us: nil
  ]

  @doc """
  Starts a linked `Refract.Server`.

  Options:
    * `:module` | `:ir` | `:elf` | `:pure_spec` | `:c` | `:c_source` - program
      source (required; `:c` / `:c_source` requires the optional `:refract_c`
      package)
    * `:program` - program function name for single-hook attach (defaults to
      first program in object)
    * `:attach` - single-hook attach spec: `{:xdp, ifname_or_index}` |
      `{:xdp, ifname_or_index, opts}` | `{:tcx, ifname_or_index, :ingress | :egress}`
      | `{:tcx, ifname_or_index, :ingress | :egress, opts}` |
      `{:tracepoint, category, name}` | `:none`
    * `:hooks` - multi-hook keyword list or map of `hook_name => attach_spec`
      (for example `[ingress: {:xdp, "veth0"}, egress: {:tcx, "veth0", :egress}]`)
    * `:source_map` - optional instruction-to-source map for verifier diagnostics
    * `:map_specs` - optional list or map of `%Refract.Schema.MapSpec{}` used
      when migrating maps during `hot_swap/3`
    * `:ringbuf_map` - optional ringbuf map name to stream via `enif_select`
    * `:ringbuf_mode` - `:list` (default) or `:packed`
    * `:ringbuf_max_events` - max samples drained per NIF call (default `512`)
    * `:ringbuf_max_bytes` - byte soft-cap per `:packed` drain (default `262_144`)
    * `:on_event` - callback for drained events:
      - in `:list` mode: `fn(event_bin) -> any()` or `{pid, tag}` (sends `{tag, events}`)
      - in `:packed` mode: `fn(packed_bin) -> any()`, `fn(count, packed_bin) -> any()`,
        or `{pid, tag}` (sends `{tag, count, packed_bin}`)
    * `:enable_stats` - enable kernel `BPF_STATS_RUN_TIME` on start (default `false`)
    * `:pin_dir` - optional `/sys/fs/bpf/...` directory for pinning link(s) + maps
      and zero-packet-drop crash/restart adoption
    * `:reuse_maps` - map of `%{map_name => fd_or_source}` before load
    * `:open_opts` - map passed to `object_open_mem/2`
    * `:compile_opts` - keyword opts forwarded to the compiler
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
  Returns live program, link, multi-hook, map, ringbuf, `ringbuf_drops`,
  debug tracing, stats, pinning, and hot-swap telemetry.
  """
  def status(server, timeout \\ 5_000), do: GenServer.call(server, :status, timeout)

  @doc """
  Transactionally compiles, loads, reuses or migrates maps, and atomically swaps
  the running program(s) on active `bpf_link` handles via `BPF_LINK_UPDATE`.

  Supports `Refract.Migration` when `migrate: true`, `map_specs:`,
  `old_map_specs:`, `new_map_specs:`, `migrate_fns:`, `migrate_key_fns:`,
  `defaults:`, or `reconcile_mode:` are supplied.
  """
  def hot_swap(server, source, opts \\ []),
    do: GenServer.call(server, {:hot_swap, source, opts}, Keyword.get(opts, :timeout, 15_000))

  @doc """
  Enables live zero-downtime per-plug RingBuf tracing on a running server
  backed by a `use Refract` module or `%Refract.IR.Module{}`.

  Recompiles the module with `debug_trace: true`, reuses all compatible live
  production maps, opens `"__refract_debug_rb"` via `enif_select`, atomically
  swaps active links via `BPF_LINK_UPDATE`, and delivers decoded per-plug trace
  maps (`%{plug_id, plug, action, src_ip, dst_ip, sport, dport, ...}`) to
  `:on_event`.

  Options:
    * `:sample` - trace sampling interval `>= 1` (default `1`)
    * `:ringbuf_kb` - debug RingBuf size in KiB (default `256`)
    * `:on_event` - `fn(trace_map) -> any()` or `{pid, tag}` (sends `{tag, traces}`)
    * `:timeout` - GenServer call timeout in ms (default `15_000`)
  """
  def debug(server, opts \\ []) when is_list(opts) do
    GenServer.call(server, {:debug, opts}, Keyword.get(opts, :timeout, 15_000))
  end

  @doc """
  Disables live debug tracing, closes `"__refract_debug_rb"`, and atomically
  swaps back to the zero-overhead production ELF reusing all live maps.
  """
  def undebug(server, opts \\ []) when is_list(opts) do
    GenServer.call(server, :undebug, Keyword.get(opts, :timeout, 15_000))
  end

  @doc """
  Dumps kernel `xlated` and `jited` bytecode for the active program (or the
  named hook/program on a multi-hook server).
  """
  def prog_dump(server, prog_or_hook \\ nil) do
    GenServer.call(server, {:prog_dump, prog_or_hook})
  end

  @doc """
  Enables or disables kernel `BPF_STATS_RUN_TIME` dynamically on a live server
  without reloading or detaching the running program.
  """
  def set_stats(server, enabled) when is_boolean(enabled),
    do: GenServer.call(server, {:set_stats, enabled})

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
  Inserts or updates an IPv4 CIDR entry in a `BPF_MAP_TYPE_LPM_TRIE` map on the
  currently active object.
  """
  def map_put_cidr(server, map_name, cidr, val_bin, flags \\ :any),
    do: GenServer.call(server, {:map_put_cidr, map_name, cidr, val_bin, flags})

  @doc """
  Deletes a map entry on the currently active object.
  """
  def map_delete(server, map_name, key_bin),
    do: GenServer.call(server, {:map_delete, map_name, key_bin})

  @doc """
  Looks up a per-CPU map entry on the currently active object.
  """
  def map_lookup_percpu(server, map_name, key_bin),
    do: GenServer.call(server, {:map_lookup_percpu, map_name, key_bin})

  @doc """
  Sums a per-CPU `u64` map entry directly in C on the currently active object.
  """
  def map_lookup_percpu_sum_u64(server, map_name, key_bin),
    do: GenServer.call(server, {:map_lookup_percpu_sum_u64, map_name, key_bin})

  @doc """
  Updates a per-CPU map entry on the currently active object.
  """
  def map_update_percpu(server, map_name, key_bin, values_or_bin, flags \\ 0),
    do: GenServer.call(server, {:map_update_percpu, map_name, key_bin, values_or_bin, flags})

  @doc """
  Batch-reads up to `max_entries` entries from a map on the active object.
  """
  def map_lookup_batch(server, map_name, batch_size \\ 64, max_entries \\ 1024),
    do: GenServer.call(server, {:map_lookup_batch, map_name, batch_size, max_entries})

  @doc """
  Dumps all entries from a map on the active object via `Refract.Map.dump/3`.
  """
  def map_dump(server, map_name, opts \\ []),
    do: GenServer.call(server, {:map_dump, map_name, opts})

  @doc """
  Inserts or updates an exact or wildcard domain entry in a reversed-FQDN
  `LPM_TRIE` map (`type: :lpm_domain`) on the active object.

      :ok = Refract.Server.map_put_domain(srv, "blocked_domains", "*.blocked.org")
  """
  def map_put_domain(server, map_name, domain, val \\ <<1::little-unsigned-32>>, flags \\ :any),
    do: GenServer.call(server, {:map_put_domain, map_name, domain, val, flags})

  @doc """
  Deletes an exact or wildcard domain entry from a reversed-FQDN `LPM_TRIE`
  map on the active object.
  """
  def map_delete_domain(server, map_name, domain),
    do: GenServer.call(server, {:map_delete_domain, map_name, domain})

  @doc """
  Reads and decodes a single BTF-described global variable from the active
  object.

      {:ok, 1234} = Refract.Server.get_global(srv, :target_pid)
  """
  def get_global(server, name),
    do: GenServer.call(server, {:get_global, name})

  @doc """
  Reads and decodes all BTF-described global variables from the active object.

      {:ok, %{"enabled" => true}} = Refract.Server.get_globals(srv)
  """
  def get_globals(server),
    do: GenServer.call(server, :get_globals)

  @doc """
  Updates a mutable (`.data` or `.bss`) global variable on the active object.
  Rejects `.rodata` writes with `{:error, {:readonly_global, name, hint}}`.

      :ok = Refract.Server.put_global(srv, :enabled, false)
  """
  def put_global(server, name, value),
    do: GenServer.call(server, {:put_global, name, value})

  @doc """
  Inserts a program into a `BPF_MAP_TYPE_PROG_ARRAY` tail-call slot on the
  active object.

      :ok = Refract.Server.map_put_prog(srv, "jump_table", 0, "tail_v2")
  """
  def map_put_prog(server, map_name, slot, prog_ref),
    do: GenServer.call(server, {:map_put_prog, map_name, slot, prog_ref})

  @doc """
  Deletes a program from a `BPF_MAP_TYPE_PROG_ARRAY` slot on the active object.
  """
  def map_delete_prog(server, map_name, slot),
    do: GenServer.call(server, {:map_delete_prog, map_name, slot})

  @doc """
  Reads the kernel program ID stored in a `BPF_MAP_TYPE_PROG_ARRAY` slot.
  """
  def map_lookup_prog_id(server, map_name, slot),
    do: GenServer.call(server, {:map_lookup_prog_id, map_name, slot})

  @doc """
  Returns the loaded kernel program file descriptor for `prog_or_hook`
  (defaults to the server's primary program).
  """
  def prog_fd(server, prog_or_hook \\ nil),
    do: GenServer.call(server, {:prog_fd, prog_or_hook})

  @doc """
  Reads an attached BPF iterator link (`iter/`) via `bpf_iter_create`.

      {:ok, bin} = Refract.Server.read_iter(srv, max_bytes: 1_048_576)
  """
  def read_iter(server, opts \\ []) when is_list(opts),
    do: GenServer.call(server, {:read_iter, opts})

  @doc """
  Resolves the effective hot-swap mode (`:atomic`, `:overlap`, or `:replace`)
  given `strategy`, kernel `link_type`, and `attach_spec`.

  Fails closed on `:atomic` when `Refract.Link.supports_atomic_update?/1` is
  `false`.
  """
  @spec resolve_swap_mode(atom(), atom(), term()) ::
          {:ok, :atomic | :overlap | :replace} | {:error, term()}
  def resolve_swap_mode(:atomic, link_type, _attach_spec) do
    if Link.supports_atomic_update?(link_type) do
      {:ok, :atomic}
    else
      hint =
        "link type #{inspect(link_type)} does not support atomic BPF_LINK_UPDATE; " <>
          "pass swap_strategy: :overlap (or :replace for freplace) to hot_swap/3"

      {:error, {:atomic_update_unsupported, link_type, hint}}
    end
  end

  def resolve_swap_mode(:overlap, _link_type, _attach_spec), do: {:ok, :overlap}
  def resolve_swap_mode(:replace, _link_type, _attach_spec), do: {:ok, :replace}

  def resolve_swap_mode(:auto, link_type, attach_spec) do
    cond do
      Link.supports_atomic_update?(link_type) ->
        {:ok, :atomic}

      freplace_target?(attach_spec) ->
        {:ok, :replace}

      true ->
        {:ok, :overlap}
    end
  end

  def resolve_swap_mode(other, _link_type, _attach_spec),
    do: {:error, {:invalid_swap_strategy, other}}

  defp freplace_target?({:freplace, _, _}), do: true
  defp freplace_target?({:freplace, _, _, _}), do: true
  defp freplace_target?(_), do: false

  @doc """
  Stops the server and releases local handles.

  For unpinned servers this immediately detaches all kernel links and frees maps.
  For pinned servers (`:pin_dir`), pinned kernel links and maps remain active
  for takeover until `unpin_and_stop/1..2` is called.
  """
  def stop(server, reason \\ :normal), do: GenServer.stop(server, reason)

  @doc """
  Unpins any pinned link(s) and maps under `:pin_dir`, removes the pin directory
  if empty, and stops the server so the kernel detaches the links immediately.
  """
  def unpin_and_stop(server, reason \\ :normal) do
    :ok = GenServer.call(server, :unpin)
    GenServer.stop(server, reason)
  end

  # ==================== GenServer Callbacks ====================

  @impl true
  def init(opts) do
    compile_opts = Keyword.get(opts, :compile_opts, [])

    open_opts =
      opts
      |> Keyword.get(:open_opts, %{})
      |> maybe_put_bpf_token(Keyword.get(opts, :bpf_token_path))

    reuse_maps = Keyword.get(opts, :reuse_maps, %{})
    attach_spec = Keyword.get(opts, :attach, Keyword.get(opts, :target, :none))
    hooks_opt = Keyword.get(opts, :hooks, Keyword.get(opts, :targets))
    ringbuf_map = Keyword.get(opts, :ringbuf_map)
    ringbuf_mode = Keyword.get(opts, :ringbuf_mode, :list)
    ringbuf_max_events = Keyword.get(opts, :ringbuf_max_events, @default_ringbuf_max_events)
    ringbuf_max_bytes = Keyword.get(opts, :ringbuf_max_bytes, @default_ringbuf_max_bytes)
    on_event = Keyword.get(opts, :on_event)
    enable_stats = Keyword.get(opts, :enable_stats, false)
    pin_dir = Keyword.get(opts, :pin_dir)
    explicit_map_specs = Keyword.get(opts, :map_specs)
    autoload = Keyword.get(opts, :autoload, :all)
    swap_strategy = Keyword.get(opts, :swap_strategy, :atomic)

    with :ok <- validate_ringbuf_opts(ringbuf_mode, ringbuf_max_events, ringbuf_max_bytes),
         :ok <- validate_pin_dir(pin_dir),
         :ok <- validate_swap_strategy(swap_strategy),
         {:ok, normalized_globals} <- Globals.normalize_overrides(Keyword.get(opts, :globals)),
         {:ok, normalized_prog_arrays} <- normalize_prog_arrays(Keyword.get(opts, :prog_arrays)),
         {:ok, normalized_hooks} <- normalize_hooks_opt(hooks_opt),
         {:ok, resolved_attach, resolved_hooks, target_pids} <-
           resolve_targets(attach_spec, normalized_hooks),
         {:ok, explicit_pids} <- normalize_pids(Keyword.get(opts, :pids) || target_pids),
         {:ok, compiled} <- compile_source(opts, compile_opts),
         effective_pids = explicit_pids || extract_ir_pids(compiled.ir),
         {:ok, compiled} <- maybe_apply_pid_filter(compiled, effective_pids, compile_opts),
         {:ok, open_info} <- Native.object_open_mem(compiled.elf, open_opts) do
      obj = open_info.object
      progs = open_info.programs
      maps = open_info.maps
      internal_maps = extract_internal_maps_set(open_info)

      source_map =
        case Keyword.fetch(opts, :source_map) do
          {:ok, sm} when is_map(sm) -> sm
          _ -> compiled.source_map
        end

      map_specs = explicit_map_specs || ir_to_map_specs(compiled.ir)

      cfg = %{
        opts: opts,
        reuse_maps: reuse_maps,
        attach_spec: resolved_attach,
        hooks: resolved_hooks,
        multi_hook: resolved_hooks != nil,
        pids: effective_pids,
        globals: normalized_globals,
        autoload: autoload,
        prog_arrays: normalized_prog_arrays,
        swap_strategy: swap_strategy,
        internal_maps: internal_maps,
        ringbuf_map: ringbuf_map,
        ringbuf_mode: ringbuf_mode,
        ringbuf_max_events: ringbuf_max_events,
        ringbuf_max_bytes: ringbuf_max_bytes,
        on_event: on_event,
        enable_stats: enable_stats,
        compile_opts: compile_opts,
        pin_dir: pin_dir,
        module: compiled.module,
        elf: compiled.elf,
        ir: compiled.ir,
        source_map: source_map,
        map_specs: map_specs
      }

      case init_opened_object(obj, progs, maps, cfg) do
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

  defp init_opened_object(obj, progs, maps, %{multi_hook: true} = cfg) do
    init_multi_hook_object(obj, progs, maps, cfg)
  end

  defp init_opened_object(obj, progs, maps, %{pin_dir: nil} = cfg) do
    requested_prog = Keyword.get(cfg.opts, :program)

    with {:ok, preload_progs, attach_targets} <-
           plan_single_attach_targets(requested_prog, progs, cfg.ir, cfg.attach_spec),
         {:ok, enabled_progs} <-
           prepare_and_load_object(
             obj,
             progs,
             %{
               autoload: cfg.autoload,
               attached_progs: preload_progs,
               attach_targets: attach_targets,
               globals: cfg.globals,
               reuse_maps: cfg.reuse_maps,
               prog_arrays: cfg.prog_arrays
             },
             %{
               source_map: cfg.source_map,
               prog_hint: requested_prog || first_prog_name(progs),
               pids: cfg.pids,
               prog_arrays: cfg.prog_arrays
             }
           ),
         {:ok, prog_name, link, links_map, is_multi} <-
           attach_single_or_auto(obj, requested_prog, enabled_progs, cfg) do
      case init_ringbuf_and_stats(obj, cfg.ringbuf_map, cfg.enable_stats) do
        {:ok, rb, sel_ref, stats_guard} ->
          {:ok,
           build_state(
             obj,
             link,
             links_map,
             rb,
             sel_ref,
             stats_guard,
             prog_name,
             enabled_progs,
             maps,
             %{cfg | multi_hook: is_multi},
             %{
               pinned_link_path: nil,
               pinned_maps: %{},
               adopted: false
             }
           )}

        {:error, _} = err ->
          destroy_links_map(links_map)
          err
      end
    end
  end

  defp init_opened_object(obj, progs, maps, %{pin_dir: pin_dir} = cfg) when is_binary(pin_dir) do
    with :ok <- File.mkdir_p(pin_dir),
         {:ok, existing_reuse, opened_pmaps, existing_pinned_maps} <-
           open_existing_pinned_maps(pin_dir, maps, cfg.internal_maps, cfg.reuse_maps) do
      try do
        link_pin_path = link_pin_path(pin_dir)
        merged_reuse = Map.merge(existing_reuse, cfg.reuse_maps)

        if cfg.attach_spec != :none and File.exists?(link_pin_path) do
          init_adopted_pinned(
            obj,
            progs,
            maps,
            cfg,
            merged_reuse,
            link_pin_path,
            existing_pinned_maps
          )
        else
          init_fresh_pinned(
            obj,
            progs,
            maps,
            cfg,
            merged_reuse,
            link_pin_path,
            existing_pinned_maps
          )
        end
      after
        Enum.each(opened_pmaps, &BpfMap.close/1)
      end
    end
  end

  defp init_multi_hook_object(obj, progs, maps, %{pin_dir: nil} = cfg) do
    with {:ok, resolved_hooks} <- resolve_hooks(cfg.hooks, cfg.ir, progs),
         attach_targets = Enum.map(resolved_hooks, fn {_h, c_name, spec} -> {c_name, spec} end),
         attached_progs = Enum.map(resolved_hooks, fn {_h, c_name, _spec} -> c_name end),
         {:ok, enabled_progs} <-
           prepare_and_load_object(
             obj,
             progs,
             %{
               autoload: cfg.autoload,
               attached_progs: attached_progs,
               attach_targets: attach_targets,
               globals: cfg.globals,
               reuse_maps: cfg.reuse_maps,
               prog_arrays: cfg.prog_arrays
             },
             %{
               source_map: cfg.source_map,
               prog_hint: first_prog_name(progs),
               pids: cfg.pids,
               prog_arrays: cfg.prog_arrays
             }
           ),
         {:ok, links_map, first_entry} <- attach_multi_hooks(obj, resolved_hooks, nil) do
      case init_ringbuf_and_stats(obj, cfg.ringbuf_map, cfg.enable_stats) do
        {:ok, rb, sel_ref, stats_guard} ->
          {:ok,
           build_state(
             obj,
             first_entry.link,
             links_map,
             rb,
             sel_ref,
             stats_guard,
             first_entry.program_name,
             enabled_progs,
             maps,
             %{cfg | attach_spec: first_entry.attach_spec},
             %{pinned_link_path: nil, pinned_maps: %{}, adopted: false}
           )}

        {:error, _} = err ->
          destroy_links_map(links_map)
          err
      end
    end
  end

  defp init_multi_hook_object(obj, progs, maps, %{pin_dir: pin_dir} = cfg)
       when is_binary(pin_dir) do
    with :ok <- File.mkdir_p(pin_dir),
         {:ok, resolved_hooks} <- resolve_hooks(cfg.hooks, cfg.ir, progs),
         {:ok, existing_reuse, opened_pmaps, existing_pinned_maps} <-
           open_existing_pinned_maps(pin_dir, maps, cfg.internal_maps, cfg.reuse_maps) do
      try do
        merged_reuse = Map.merge(existing_reuse, cfg.reuse_maps)
        attach_targets = Enum.map(resolved_hooks, fn {_h, c_name, spec} -> {c_name, spec} end)
        attached_progs = Enum.map(resolved_hooks, fn {_h, c_name, _spec} -> c_name end)

        with {:ok, enabled_progs} <-
               prepare_and_load_object(
                 obj,
                 progs,
                 %{
                   autoload: cfg.autoload,
                   attached_progs: attached_progs,
                   attach_targets: attach_targets,
                   globals: cfg.globals,
                   reuse_maps: merged_reuse,
                   prog_arrays: cfg.prog_arrays
                 },
                 %{
                   source_map: cfg.source_map,
                   prog_hint: first_prog_name(progs),
                   pids: cfg.pids,
                   prog_arrays: cfg.prog_arrays
                 }
               ),
             {:ok, links_map, first_entry, any_adopted} <-
               attach_or_adopt_multi_hooks_pinned(obj, resolved_hooks, pin_dir) do
          pin_res =
            with {:ok, all_pinned_maps, newly_pinned_maps} <-
                   pin_missing_maps(obj, maps, cfg.internal_maps, pin_dir, existing_pinned_maps) do
              case init_ringbuf_and_stats(obj, cfg.ringbuf_map, cfg.enable_stats) do
                {:ok, rb, sel_ref, stats_guard} ->
                  {:ok,
                   build_state(
                     obj,
                     first_entry.link,
                     links_map,
                     rb,
                     sel_ref,
                     stats_guard,
                     first_entry.program_name,
                     enabled_progs,
                     maps,
                     %{cfg | attach_spec: first_entry.attach_spec},
                     %{
                       pinned_link_path: first_entry.pinned_path,
                       pinned_maps: all_pinned_maps,
                       adopted: any_adopted
                     }
                   )}

                {:error, _} = err ->
                  rollback_pinned_maps(obj, newly_pinned_maps)
                  err
              end
            end

          case pin_res do
            {:ok, _} = ok ->
              ok

            {:error, _} = err ->
              destroy_links_map(links_map)
              err
          end
        end
      after
        Enum.each(opened_pmaps, &BpfMap.close/1)
      end
    end
  end

  defp init_adopted_pinned(
         obj,
         progs,
         maps,
         cfg,
         merged_reuse,
         link_pin_path,
         existing_pinned_maps
       ) do
    requested_prog = Keyword.get(cfg.opts, :program)
    prog_hint = requested_prog || first_prog_name(progs)

    with {:ok, link} <- Link.open_pinned(link_pin_path) do
      result =
        with {:ok, preload_progs, attach_targets} <-
               plan_single_attach_targets(requested_prog, progs, cfg.ir, cfg.attach_spec),
             {:ok, enabled_progs} <-
               prepare_and_load_object(
                 obj,
                 progs,
                 %{
                   autoload: cfg.autoload,
                   attached_progs: preload_progs,
                   attach_targets: attach_targets,
                   globals: cfg.globals,
                   reuse_maps: merged_reuse,
                   prog_arrays: cfg.prog_arrays
                 },
                 %{
                   source_map: cfg.source_map,
                   prog_hint: prog_hint,
                   pids: cfg.pids,
                   prog_arrays: cfg.prog_arrays
                 }
               ),
             {:ok, prog_name} <- resolve_program_name(requested_prog, enabled_progs, cfg.ir),
             :ok <- Link.update_program(link, obj, prog_name),
             {:ok, all_pinned_maps, newly_pinned_maps} <-
               pin_missing_maps(obj, maps, cfg.internal_maps, cfg.pin_dir, existing_pinned_maps) do
          links_map = %{
            primary: %{
              link: link,
              program_name: prog_name,
              attach_spec: cfg.attach_spec,
              pinned_path: link_pin_path
            }
          }

          case init_ringbuf_and_stats(obj, cfg.ringbuf_map, cfg.enable_stats) do
            {:ok, rb, sel_ref, stats_guard} ->
              {:ok,
               build_state(
                 obj,
                 link,
                 links_map,
                 rb,
                 sel_ref,
                 stats_guard,
                 prog_name,
                 enabled_progs,
                 maps,
                 cfg,
                 %{
                   pinned_link_path: link_pin_path,
                   pinned_maps: all_pinned_maps,
                   adopted: true
                 }
               )}

            {:error, _} = err ->
              rollback_pinned_maps(obj, newly_pinned_maps)
              err
          end
        end

      case result do
        {:ok, _} = ok ->
          ok

        {:error, _} = err ->
          # Closes only userspace FD; existing pinned link stays live in the kernel
          Link.destroy(link)
          err
      end
    end
  end

  defp init_fresh_pinned(
         obj,
         progs,
         maps,
         cfg,
         merged_reuse,
         link_pin_path,
         existing_pinned_maps
       ) do
    requested_prog = Keyword.get(cfg.opts, :program)
    prog_hint = requested_prog || first_prog_name(progs)

    with {:ok, preload_progs, attach_targets} <-
           plan_single_attach_targets(requested_prog, progs, cfg.ir, cfg.attach_spec),
         {:ok, enabled_progs} <-
           prepare_and_load_object(
             obj,
             progs,
             %{
               autoload: cfg.autoload,
               attached_progs: preload_progs,
               attach_targets: attach_targets,
               globals: cfg.globals,
               reuse_maps: merged_reuse,
               prog_arrays: cfg.prog_arrays
             },
             %{
               source_map: cfg.source_map,
               prog_hint: prog_hint,
               pids: cfg.pids,
               prog_arrays: cfg.prog_arrays
             }
           ),
         {:ok, prog_name} <- resolve_program_name(requested_prog, enabled_progs, cfg.ir),
         {:ok, link} <- Link.attach(obj, prog_name, cfg.attach_spec) do
      pin_result =
        with {:ok, pinned_link} <- maybe_pin_link(link, link_pin_path),
             {:ok, all_pinned_maps, newly_pinned_maps} <-
               pin_missing_maps(obj, maps, cfg.internal_maps, cfg.pin_dir, existing_pinned_maps) do
          links_map =
            if link do
              %{
                primary: %{
                  link: link,
                  program_name: prog_name,
                  attach_spec: cfg.attach_spec,
                  pinned_path: pinned_link
                }
              }
            else
              %{}
            end

          case init_ringbuf_and_stats(obj, cfg.ringbuf_map, cfg.enable_stats) do
            {:ok, rb, sel_ref, stats_guard} ->
              {:ok,
               build_state(
                 obj,
                 link,
                 links_map,
                 rb,
                 sel_ref,
                 stats_guard,
                 prog_name,
                 enabled_progs,
                 maps,
                 cfg,
                 %{
                   pinned_link_path: pinned_link,
                   pinned_maps: all_pinned_maps,
                   adopted: false
                 }
               )}

            {:error, _} = err ->
              rollback_pinned_maps(obj, newly_pinned_maps)
              if link && pinned_link, do: Link.unpin(link, pinned_link)
              err
          end
        else
          {:error, _} = err ->
            if link, do: Link.unpin(link, link_pin_path)
            err
        end

      case pin_result do
        {:ok, _} = ok ->
          ok

        {:error, _} = err ->
          if link, do: Link.destroy(link)
          err
      end
    end
  end

  defp build_state(
         obj,
         link,
         links_map,
         rb,
         sel_ref,
         stats_guard,
         prog_name,
         progs,
         maps,
         cfg,
         pin_meta
       ) do
    %__MODULE__{
      object: obj,
      link: link,
      links: links_map,
      multi_hook: cfg.multi_hook,
      ringbuf: rb,
      ringbuf_map: cfg.ringbuf_map,
      select_ref: sel_ref,
      drain_ref: nil,
      stats_guard: stats_guard,
      program_name: prog_name,
      programs: progs,
      internal_maps: cfg.internal_maps,
      globals: cfg.globals,
      autoload: cfg.autoload,
      prog_arrays: cfg.prog_arrays,
      swap_strategy: cfg.swap_strategy,
      attach_spec: cfg.attach_spec,
      maps: maps,
      on_event: cfg.on_event,
      compile_opts: cfg.compile_opts,
      pin_dir: cfg.pin_dir,
      pinned_link_path: pin_meta.pinned_link_path,
      pinned_maps: pin_meta.pinned_maps,
      adopted: pin_meta.adopted,
      module: cfg.module,
      elf: cfg.elf,
      ir: cfg.ir,
      source_map: cfg.source_map,
      map_specs: cfg.map_specs,
      prod_elf: cfg.elf,
      prod_ir: cfg.ir,
      prod_source_map: cfg.source_map,
      prod_map_specs: cfg.map_specs,
      pids: cfg.pids,
      ringbuf_max_events: cfg.ringbuf_max_events,
      ringbuf_max_bytes: cfg.ringbuf_max_bytes,
      ringbuf_mode: cfg.ringbuf_mode
    }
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

    hooks_info =
      Map.new(state.links, fn {hook_name, entry} ->
        pinfo =
          case Telemetry.prog_info(state.object, entry.program_name) do
            {:ok, info} -> info
            {:error, _} = err -> err
          end

        linfo =
          if entry.link do
            case Link.info(entry.link) do
              {:ok, info} -> info
              {:error, _} = err -> err
            end
          else
            nil
          end

        {hook_name, %{program: pinfo, link: linfo, attach_spec: entry.attach_spec}}
      end)

    map_infos =
      Enum.reduce(state.maps, %{}, fn mname, acc ->
        case BpfMap.info(state.object, mname) do
          {:ok, info} -> Map.put(acc, mname, info)
          {:error, _} -> acc
        end
      end)

    ringbuf_drops = read_ringbuf_drops(state.object, state.maps)

    reply = %{
      module: state.module,
      program: prog_info,
      programs: state.programs,
      link: link_info,
      hooks: hooks_info,
      maps: map_infos,
      map_names: state.maps,
      ringbuf_active: state.ringbuf != nil,
      ringbuf_mode: state.ringbuf_mode,
      ringbuf_max_events: state.ringbuf_max_events,
      ringbuf_drops: ringbuf_drops,
      debug_active: state.debug_active,
      debug_events_received: state.debug_events_received,
      stats_enabled: state.stats_guard != nil,
      pinned: state.pin_dir != nil,
      pin_dir: state.pin_dir,
      adopted: state.adopted,
      select_wakeups: state.select_wakeups,
      drain_yields: state.drain_yields,
      events_received: state.events_received,
      swap_count: state.swap_count,
      last_wake_drain_us: state.last_wake_drain_us
    }

    {:reply, {:ok, reply}, state}
  end

  def handle_call({:hot_swap, source, opts}, _from, state) do
    if not has_active_links?(state) do
      {:reply, {:error, :no_active_link}, state}
    else
      do_hot_swap(source, opts, state)
    end
  end

  def handle_call({:debug, opts}, _from, state) do
    if not has_active_links?(state) do
      {:reply, {:error, :no_active_link}, state}
    else
      do_debug(opts, state)
    end
  end

  def handle_call(:undebug, _from, state) do
    if not state.debug_active do
      {:reply, {:ok, %{debug_active: false, swapped: false}}, state}
    else
      do_undebug(state)
    end
  end

  def handle_call({:prog_dump, prog_or_hook}, _from, state) do
    target_prog = resolve_dump_program(prog_or_hook, state)
    {:reply, Telemetry.prog_dump(state.object, target_prog), state}
  end

  def handle_call({:set_stats, true}, _from, %{stats_guard: guard} = state) when guard != nil do
    {:reply, :ok, state}
  end

  def handle_call({:set_stats, true}, _from, state) do
    case Telemetry.enable_runtime_stats() do
      {:ok, guard} -> {:reply, :ok, %{state | stats_guard: guard}}
      {:error, _} = err -> {:reply, err, state}
    end
  end

  def handle_call({:set_stats, false}, _from, %{stats_guard: nil} = state) do
    {:reply, :ok, state}
  end

  def handle_call({:set_stats, false}, _from, %{stats_guard: guard} = state) do
    _ = Telemetry.disable_runtime_stats(guard)
    {:reply, :ok, %{state | stats_guard: nil}}
  end

  def handle_call(:unpin, _from, state) do
    if map_size(state.links) > 0 do
      Enum.each(state.links, fn {_hook, entry} ->
        if entry.link && entry.pinned_path do
          _ = Link.unpin(entry.link, entry.pinned_path)
        end
      end)
    else
      if state.link && state.pinned_link_path do
        _ = Link.unpin(state.link, state.pinned_link_path)
      end
    end

    Enum.each(state.pinned_maps, fn {mname, mpath} ->
      case BpfMap.unpin(state.object, mname, mpath) do
        :ok -> :ok
        {:error, _} -> _ = File.rm(mpath)
      end
    end)

    if is_binary(state.pin_dir) do
      _ = File.rmdir(state.pin_dir)
    end

    unpinned_links =
      Map.new(state.links, fn {hook, entry} -> {hook, %{entry | pinned_path: nil}} end)

    new_state = %{
      state
      | pin_dir: nil,
        pinned_link_path: nil,
        pinned_maps: %{},
        links: unpinned_links
    }

    {:reply, :ok, new_state}
  end

  def handle_call({:map_lookup, map_name, key_bin}, _from, state) do
    {:reply, BpfMap.lookup(state.object, map_name, key_bin), state}
  end

  def handle_call({:map_update, map_name, key_bin, val_bin, flags}, _from, state) do
    {:reply, BpfMap.update(state.object, map_name, key_bin, val_bin, flags), state}
  end

  def handle_call({:map_put_cidr, map_name, cidr, val_bin, flags}, _from, state) do
    {:reply, BpfMap.put_cidr(state.object, map_name, cidr, val_bin, flags), state}
  end

  def handle_call({:map_delete, map_name, key_bin}, _from, state) do
    {:reply, BpfMap.delete(state.object, map_name, key_bin), state}
  end

  def handle_call({:map_lookup_percpu, map_name, key_bin}, _from, state) do
    {:reply, BpfMap.lookup_percpu(state.object, map_name, key_bin), state}
  end

  def handle_call({:map_lookup_percpu_sum_u64, map_name, key_bin}, _from, state) do
    {:reply, BpfMap.lookup_percpu_sum_u64(state.object, map_name, key_bin), state}
  end

  def handle_call({:map_update_percpu, map_name, key_bin, values_or_bin, flags}, _from, state) do
    {:reply, BpfMap.update_percpu(state.object, map_name, key_bin, values_or_bin, flags), state}
  end

  def handle_call({:map_lookup_batch, map_name, batch_size, max_entries}, _from, state) do
    {:reply, BpfMap.lookup_batch(state.object, map_name, batch_size, max_entries), state}
  end

  def handle_call({:map_dump, map_name, opts}, _from, state) do
    {:reply, BpfMap.dump(state.object, map_name, opts), state}
  end

  def handle_call({:map_put_domain, map_name, domain, val, flags}, _from, state) do
    {:reply, BpfMap.put_domain(state.object, map_name, domain, val, flags), state}
  end

  def handle_call({:map_delete_domain, map_name, domain}, _from, state) do
    {:reply, BpfMap.delete_domain(state.object, map_name, domain), state}
  end

  def handle_call({:get_global, name}, _from, state) do
    {:reply, Globals.get_global(state.object, name), state}
  end

  def handle_call(:get_globals, _from, state) do
    {:reply, Globals.get_globals(state.object), state}
  end

  def handle_call({:put_global, name, value}, _from, state) do
    case Globals.put_global(state.object, name, value) do
      :ok ->
        key = if is_atom(name), do: Atom.to_string(name), else: name
        {:reply, :ok, %{state | globals: Map.put(state.globals, key, value)}}

      {:error, _} = err ->
        {:reply, err, state}
    end
  end

  def handle_call({:map_put_prog, map_name, slot, prog_ref}, _from, state) do
    resolved_ref = resolve_server_prog_ref(state, prog_ref)
    {:reply, BpfMap.put_prog(state.object, to_string(map_name), slot, resolved_ref), state}
  end

  def handle_call({:map_delete_prog, map_name, slot}, _from, state) do
    {:reply, BpfMap.delete_prog(state.object, to_string(map_name), slot), state}
  end

  def handle_call({:map_lookup_prog_id, map_name, slot}, _from, state) do
    {:reply, BpfMap.lookup_prog_id(state.object, to_string(map_name), slot), state}
  end

  def handle_call({:prog_fd, prog_or_hook}, _from, state) do
    target_prog = resolve_dump_program(prog_or_hook, state)
    {:reply, Native.prog_fd(state.object, target_prog), state}
  end

  def handle_call({:read_iter, opts}, _from, state) do
    {hook, iter_opts} = Keyword.pop(opts, :hook)

    link =
      case hook do
        nil -> state.link
        h -> get_in(state.links, [h, :link])
      end

    if is_nil(link) do
      {:reply, {:error, :no_active_link}, state}
    else
      {:reply, Link.read_iter(link, iter_opts), state}
    end
  end

  @impl true
  def handle_info({:select, rb, ref, :ready_input}, %{ringbuf: rb, select_ref: ref} = state) do
    state = %{state | select_ref: nil, select_wakeups: state.select_wakeups + 1}
    drain_ringbuf_batch(state)
  end

  def handle_info({:refract_drain, ref}, %{ringbuf: rb, drain_ref: ref} = state)
      when rb != nil and ref != nil do
    state = %{state | drain_ref: nil, drain_yields: state.drain_yields + 1}
    drain_ringbuf_batch(state)
  end

  def handle_info(
        {:select, drb, dref, :ready_input},
        %{debug_ringbuf: drb, debug_select_ref: dref} = state
      ) do
    state = %{state | debug_select_ref: nil}
    drain_debug_ringbuf_batch(state)
  end

  def handle_info(
        {:refract_debug_drain, ref},
        %{debug_ringbuf: drb, debug_drain_ref: ref} = state
      )
      when drb != nil and ref != nil do
    state = %{state | debug_drain_ref: nil}
    drain_debug_ringbuf_batch(state)
  end

  def handle_info(_msg, state), do: {:noreply, state}

  @impl true
  def terminate(_reason, state) do
    if state.debug_ringbuf, do: RingBuf.close(state.debug_ringbuf)
    if state.ringbuf, do: RingBuf.close(state.ringbuf)

    if map_size(state.links) > 0 do
      destroy_links_map(state.links)
    else
      if state.link, do: Link.destroy(state.link)
    end

    if state.object, do: Native.object_close(state.object)
    if state.stats_guard, do: Telemetry.disable_runtime_stats(state.stats_guard)
    :ok
  end

  # ==================== RingBuf Bounded Draining ====================

  defp drain_ringbuf_batch(%{ringbuf_mode: :list} = state) do
    t0 = System.monotonic_time(:microsecond)

    case RingBuf.consume(state.ringbuf, max_events: state.ringbuf_max_events) do
      {:ok, events, has_more} ->
        drain_us = System.monotonic_time(:microsecond) - t0
        dispatch_events(state.on_event, events)

        next_state = %{
          state
          | events_received: state.events_received + length(events),
            last_wake_drain_us: drain_us
        }

        maybe_yield_or_rearm(next_state, has_more)

      {:error, :closed} ->
        {:noreply, %{state | select_ref: nil, drain_ref: nil}}

      {:error, _reason} ->
        maybe_yield_or_rearm(state, false)
    end
  end

  defp drain_ringbuf_batch(%{ringbuf_mode: :packed} = state) do
    t0 = System.monotonic_time(:microsecond)

    case RingBuf.consume_packed(state.ringbuf,
           max_events: state.ringbuf_max_events,
           max_bytes: state.ringbuf_max_bytes
         ) do
      {:ok, count, packed_bin, has_more} ->
        drain_us = System.monotonic_time(:microsecond) - t0
        if count > 0, do: dispatch_packed(state.on_event, count, packed_bin)

        next_state = %{
          state
          | events_received: state.events_received + count,
            last_wake_drain_us: drain_us
        }

        maybe_yield_or_rearm(next_state, has_more)

      {:error, :closed} ->
        {:noreply, %{state | select_ref: nil, drain_ref: nil}}

      {:error, _reason} ->
        maybe_yield_or_rearm(state, false)
    end
  end

  defp maybe_yield_or_rearm(state, true) do
    drain_ref = make_ref()
    send(self(), {:refract_drain, drain_ref})
    {:noreply, %{state | drain_ref: drain_ref}}
  end

  defp maybe_yield_or_rearm(state, false) do
    new_ref = make_ref()

    case RingBuf.select(state.ringbuf, new_ref) do
      :ok ->
        {:noreply, %{state | select_ref: new_ref, drain_ref: nil}}

      {:error, :closed} ->
        {:noreply, %{state | select_ref: nil, drain_ref: nil}}
    end
  end

  defp drain_debug_ringbuf_batch(state) do
    case RingBuf.consume(state.debug_ringbuf, max_events: state.ringbuf_max_events) do
      {:ok, raw_events, has_more} ->
        decoded =
          Enum.flat_map(raw_events, fn bin ->
            case Packet.decode_event(bin) do
              {:ok, ev} ->
                plug = Map.get(state.debug_plug_lookup, ev.plug_id)
                [Map.put(ev, :plug, plug)]

              {:error, _} ->
                []
            end
          end)

        dispatch_events(state.debug_on_event, decoded)

        next_state = %{
          state
          | debug_events_received: state.debug_events_received + length(decoded)
        }

        maybe_yield_or_rearm_debug(next_state, has_more)

      {:error, :closed} ->
        {:noreply, %{state | debug_select_ref: nil, debug_drain_ref: nil}}

      {:error, _reason} ->
        maybe_yield_or_rearm_debug(state, false)
    end
  end

  defp maybe_yield_or_rearm_debug(state, true) do
    drain_ref = make_ref()
    send(self(), {:refract_debug_drain, drain_ref})
    {:noreply, %{state | debug_drain_ref: drain_ref}}
  end

  defp maybe_yield_or_rearm_debug(state, false) do
    new_ref = make_ref()

    case RingBuf.select(state.debug_ringbuf, new_ref) do
      :ok ->
        {:noreply, %{state | debug_select_ref: new_ref, debug_drain_ref: nil}}

      {:error, :closed} ->
        {:noreply, %{state | debug_select_ref: nil, debug_drain_ref: nil}}
    end
  end

  # ==================== Live Zero-Downtime Debug / Undebug ====================

  defp do_debug(opts, state) do
    t_total = System.monotonic_time(:microsecond)
    sample = Keyword.get(opts, :sample, 1)
    ringbuf_kb = Keyword.get(opts, :ringbuf_kb, 256)

    on_event =
      if Keyword.has_key?(opts, :on_event) do
        Keyword.get(opts, :on_event)
      else
        &default_debug_printer/1
      end

    base_ir = state.prod_ir || state.ir
    base_elf = state.prod_elf || state.elf
    base_sm = state.prod_source_map || state.source_map
    base_specs = state.prod_map_specs || state.map_specs

    with {:ok, debug_compiled} <-
           compile_debug_candidate(state.module, base_ir, sample, ringbuf_kb),
         {:ok, open_info} <- Native.object_open_mem(debug_compiled.elf, %{}) do
      new_obj = open_info.object
      new_progs = open_info.programs
      new_maps = open_info.maps
      new_internal_maps = extract_internal_maps_set(open_info)

      reuse_map =
        build_compatible_reuse_map(state, debug_compiled.ir, new_maps, new_internal_maps)

      result =
        with {:ok, enabled_progs} <-
               prepare_and_load_object(
                 new_obj,
                 new_progs,
                 %{
                   autoload: state.autoload,
                   attached_progs: active_attached_progs(state),
                   attach_targets: [],
                   globals: state.globals,
                   globals_ignore_unknown: true,
                   reuse_maps: reuse_map,
                   prog_arrays: state.prog_arrays
                 },
                 %{
                   source_map: debug_compiled.source_map,
                   prog_hint: first_prog_name(new_progs),
                   pids: state.pids,
                   prog_arrays: state.prog_arrays
                 }
               ),
             {:ok, debug_rb, debug_sel_ref} <- maybe_open_ringbuf(new_obj, @debug_ringbuf_name) do
          case swap_all_links(
                 state,
                 new_obj,
                 enabled_progs,
                 debug_compiled.ir,
                 nil,
                 state.swap_strategy
               ) do
            {:ok, new_prog_name, new_link, new_pin_path, updated_links, link_update_us, _mode} ->
              {:ok, enabled_progs, new_prog_name, new_link, new_pin_path, updated_links, debug_rb,
               debug_sel_ref, link_update_us}

            {:error, _} = err ->
              if debug_rb, do: RingBuf.close(debug_rb)
              err
          end
        end

      case result do
        {:ok, enabled_progs, new_prog_name, new_link, new_pin_path, updated_links, debug_rb,
         debug_sel_ref, link_update_us} ->
          if state.debug_ringbuf, do: RingBuf.close(state.debug_ringbuf)
          Native.object_close(state.object)

          {:ok, new_prog_info} = Telemetry.prog_info(new_obj, new_prog_name)
          link_ids = collect_link_ids(updated_links, new_link)
          plug_lookup = build_plug_lookup(base_ir || debug_compiled.ir)

          new_state = %{
            state
            | object: new_obj,
              link: new_link,
              pinned_link_path: new_pin_path,
              program_name: new_prog_name,
              programs: enabled_progs,
              internal_maps: new_internal_maps,
              links: updated_links,
              maps: new_maps,
              ir: debug_compiled.ir,
              source_map: debug_compiled.source_map,
              debug_active: true,
              debug_sample: sample,
              debug_ringbuf: debug_rb,
              debug_select_ref: debug_sel_ref,
              debug_drain_ref: nil,
              debug_on_event: on_event,
              debug_plug_lookup: plug_lookup,
              prod_elf: base_elf,
              prod_ir: base_ir,
              prod_source_map: base_sm,
              prod_map_specs: base_specs,
              swap_count: state.swap_count + 1
          }

          meta = %{
            debug_active: true,
            sample: sample,
            debug_stream: @debug_ringbuf_name,
            compile_us: debug_compiled.elapsed_us,
            link_update_us: link_update_us,
            total_us: System.monotonic_time(:microsecond) - t_total,
            reused_maps: Map.keys(reuse_map),
            new_prog_id: new_prog_info.id,
            link_id: primary_link_id(link_ids, new_link),
            link_ids: link_ids
          }

          {:reply, {:ok, meta}, new_state}

        {:error, _} = err ->
          Native.object_close(new_obj)
          {:reply, err, state}
      end
    else
      {:error, _} = err -> {:reply, err, state}
    end
  end

  defp do_undebug(state) do
    t_total = System.monotonic_time(:microsecond)

    with {:ok, prod_elf} <- resolve_prod_elf(state),
         {:ok, open_info} <- Native.object_open_mem(prod_elf, %{}) do
      new_obj = open_info.object
      new_progs = open_info.programs
      new_maps = open_info.maps
      new_internal_maps = extract_internal_maps_set(open_info)
      reuse_map = build_compatible_reuse_map(state, state.prod_ir, new_maps, new_internal_maps)

      result =
        with {:ok, enabled_progs} <-
               prepare_and_load_object(
                 new_obj,
                 new_progs,
                 %{
                   autoload: state.autoload,
                   attached_progs: active_attached_progs(state),
                   attach_targets: [],
                   globals: state.globals,
                   globals_ignore_unknown: true,
                   reuse_maps: reuse_map,
                   prog_arrays: state.prog_arrays
                 },
                 %{
                   source_map: state.prod_source_map,
                   prog_hint: first_prog_name(new_progs),
                   pids: state.pids,
                   prog_arrays: state.prog_arrays
                 }
               ),
             {:ok, new_prog_name, new_link, new_pin_path, updated_links, link_update_us, _mode} <-
               swap_all_links(
                 state,
                 new_obj,
                 enabled_progs,
                 state.prod_ir,
                 nil,
                 state.swap_strategy
               ) do
          {:ok, enabled_progs, new_prog_name, new_link, new_pin_path, updated_links,
           link_update_us}
        end

      case result do
        {:ok, enabled_progs, new_prog_name, new_link, new_pin_path, updated_links, link_update_us} ->
          if state.debug_ringbuf, do: RingBuf.close(state.debug_ringbuf)
          Native.object_close(state.object)

          {:ok, new_prog_info} = Telemetry.prog_info(new_obj, new_prog_name)
          link_ids = collect_link_ids(updated_links, new_link)

          new_state = %{
            state
            | object: new_obj,
              link: new_link,
              pinned_link_path: new_pin_path,
              program_name: new_prog_name,
              programs: enabled_progs,
              internal_maps: new_internal_maps,
              links: updated_links,
              maps: new_maps,
              elf: prod_elf,
              ir: state.prod_ir,
              source_map: state.prod_source_map,
              map_specs: state.prod_map_specs,
              debug_active: false,
              debug_ringbuf: nil,
              debug_select_ref: nil,
              debug_drain_ref: nil,
              debug_on_event: nil,
              swap_count: state.swap_count + 1
          }

          meta = %{
            debug_active: false,
            swapped: true,
            link_update_us: link_update_us,
            total_us: System.monotonic_time(:microsecond) - t_total,
            reused_maps: Map.keys(reuse_map),
            new_prog_id: new_prog_info.id,
            link_id: primary_link_id(link_ids, new_link),
            link_ids: link_ids
          }

          {:reply, {:ok, meta}, new_state}

        {:error, _} = err ->
          Native.object_close(new_obj)
          {:reply, err, state}
      end
    else
      {:error, _} = err -> {:reply, err, state}
    end
  end

  defp compile_debug_candidate(mod, _base_ir, sample, ringbuf_kb)
       when is_atom(mod) and not is_nil(mod) do
    Code.ensure_loaded!(mod)

    if function_exported?(mod, :compile_debug, 1) do
      mod.compile_debug(sample: sample, ringbuf_kb: ringbuf_kb)
    else
      {:error, :missing_ir_for_debug}
    end
  end

  defp compile_debug_candidate(_mod, %IR.Module{} = ir, sample, ringbuf_kb) do
    Compiler.Pure.compile_ir(ir, debug_trace: true, sample: sample, ringbuf_kb: ringbuf_kb)
  end

  defp compile_debug_candidate(_mod, nil, _sample, _ringbuf_kb) do
    {:error, :missing_ir_for_debug}
  end

  defp resolve_prod_elf(%{prod_elf: elf}) when is_binary(elf), do: {:ok, elf}

  defp resolve_prod_elf(%{module: mod}) when is_atom(mod) and not is_nil(mod),
    do: {:ok, mod.__refract__(:elf)}

  defp resolve_prod_elf(%{prod_ir: %IR.Module{} = ir}) do
    with {:ok, compiled} <- Compiler.Pure.compile_ir(ir) do
      {:ok, compiled.elf}
    end
  end

  defp resolve_prod_elf(_), do: {:error, :missing_production_elf}

  defp build_plug_lookup(nil), do: %{0 => :default}

  defp build_plug_lookup(%IR.Module{programs: progs}) do
    base = %{0 => :default}

    progs
    |> Enum.reverse()
    |> Enum.reduce(base, fn %Program{ops: ops}, acc ->
      Enum.reduce(IR.flatten_ops(ops), acc, fn op, acc2 ->
        Map.put(acc2, op.plug_id, op.plug)
      end)
    end)
  end

  defp default_debug_printer(ev) do
    IO.inspect(ev, label: "refract.debug")
  end

  # ==================== Hot-Swap & Migration ====================

  defp do_hot_swap(source, opts, state) do
    t_total = System.monotonic_time(:microsecond)
    compile_opts = Keyword.get(opts, :compile_opts, state.compile_opts)

    open_opts =
      opts
      |> Keyword.get(:open_opts, %{})
      |> maybe_put_bpf_token(Keyword.get(opts, :bpf_token_path))

    requested_prog = Keyword.get(opts, :program)
    swap_strategy = Keyword.get(opts, :swap_strategy, state.swap_strategy)
    autoload = Keyword.get(opts, :autoload, state.autoload)

    old_prog_id =
      case Telemetry.prog_info(state.object, state.program_name) do
        {:ok, %{id: id}} -> id
        _ -> nil
      end

    with :ok <- validate_swap_strategy(swap_strategy),
         {:ok, explicit_globals} <- Globals.normalize_overrides(Keyword.get(opts, :globals)),
         {:ok, swap_prog_arrays} <-
           normalize_prog_arrays(Keyword.get(opts, :prog_arrays, state.prog_arrays)),
         {:ok, cand} <- compile_source(normalize_source(source), compile_opts),
         {:ok, cand} <- maybe_apply_pid_filter(cand, state.pids, compile_opts),
         t_swap = System.monotonic_time(:microsecond),
         {:ok, open_info} <- Native.object_open_mem(cand.elf, open_opts) do
      new_obj = open_info.object
      new_progs = open_info.programs
      new_maps = open_info.maps
      new_internal_maps = extract_internal_maps_set(open_info)

      cand_sm =
        case Keyword.fetch(opts, :source_map) do
          {:ok, sm} when is_map(sm) -> sm
          _ -> cand.source_map
        end

      merged_globals = Map.merge(state.globals, explicit_globals)

      swap_ctx = %{
        cand: cand,
        cand_sm: cand_sm,
        new_obj: new_obj,
        new_progs: new_progs,
        new_maps: new_maps,
        new_internal_maps: new_internal_maps,
        requested_prog: requested_prog,
        swap_strategy: swap_strategy,
        autoload: autoload,
        inherited_globals: state.globals,
        explicit_globals: explicit_globals,
        merged_globals: merged_globals,
        prog_arrays: swap_prog_arrays,
        opts: opts,
        old_prog_id: old_prog_id,
        t_swap: t_swap,
        t_total: t_total
      }

      if use_migration?(opts) do
        do_migrated_hot_swap(state, swap_ctx)
      else
        do_direct_hot_swap(state, swap_ctx)
      end
    else
      {:error, _} = err ->
        {:reply, err, state}
    end
  end

  defp do_direct_hot_swap(state, ctx) do
    %{
      cand: cand,
      cand_sm: cand_sm,
      new_obj: new_obj,
      new_progs: new_progs,
      new_maps: new_maps,
      new_internal_maps: new_internal_maps,
      requested_prog: requested_prog,
      swap_strategy: swap_strategy,
      autoload: autoload,
      inherited_globals: inherited_globals,
      explicit_globals: explicit_globals,
      merged_globals: merged_globals,
      prog_arrays: prog_arrays,
      opts: opts,
      old_prog_id: old_prog_id,
      t_swap: t_swap,
      t_total: t_total
    } = ctx

    reuse_map = build_hot_swap_reuse(state, new_maps, new_internal_maps, opts)
    prog_hint = requested_prog || first_prog_name(new_progs)

    swap_result =
      with {:ok, preload_targets} <-
             plan_hot_swap_attach_targets(state, new_progs, cand.ir, requested_prog),
           {:ok, enabled_progs} <-
             prepare_and_load_object(
               new_obj,
               new_progs,
               %{
                 autoload: autoload,
                 attached_progs: Enum.map(preload_targets, &elem(&1, 0)),
                 attach_targets: preload_targets,
                 inherited_globals: inherited_globals,
                 explicit_globals: explicit_globals,
                 reuse_maps: reuse_map,
                 prog_arrays: prog_arrays
               },
               %{
                 source_map: cand_sm,
                 prog_hint: prog_hint,
                 pids: state.pids,
                 prog_arrays: prog_arrays
               }
             ),
           {:ok, new_prog_name, new_link, new_pin_path, updated_links, link_update_us, swap_mode} <-
             swap_all_links(state, new_obj, enabled_progs, cand.ir, requested_prog, swap_strategy) do
        {:ok, enabled_progs, new_prog_name, new_link, new_pin_path, updated_links, link_update_us,
         swap_mode}
      end

    case swap_result do
      {:ok, enabled_progs, new_prog_name, new_link, new_pin_path, updated_links, link_update_us,
       swap_mode} ->
        swap_us = System.monotonic_time(:microsecond) - t_swap
        total_us = System.monotonic_time(:microsecond) - t_total

        updated_pinned_maps =
          if is_binary(state.pin_dir) do
            case pin_missing_maps(
                   new_obj,
                   new_maps,
                   new_internal_maps,
                   state.pin_dir,
                   state.pinned_maps
                 ) do
              {:ok, all_pinned, _newly} -> all_pinned
              {:error, _} -> state.pinned_maps
            end
          else
            state.pinned_maps
          end

        if state.debug_ringbuf, do: RingBuf.close(state.debug_ringbuf)
        Native.object_close(state.object)

        {:ok, new_prog_info} = Telemetry.prog_info(new_obj, new_prog_name)
        link_ids = collect_link_ids(updated_links, new_link)

        new_map_specs =
          Keyword.get(opts, :map_specs) || ir_to_map_specs(cand.ir) || state.map_specs

        new_state = %{
          state
          | object: new_obj,
            link: new_link,
            pinned_link_path: new_pin_path,
            program_name: new_prog_name,
            programs: enabled_progs,
            internal_maps: new_internal_maps,
            globals: merged_globals,
            autoload: autoload,
            prog_arrays: prog_arrays,
            links: updated_links,
            maps: new_maps,
            module: cand.module || state.module,
            elf: cand.elf,
            ir: cand.ir,
            source_map: cand_sm,
            map_specs: new_map_specs,
            prod_elf: cand.elf,
            prod_ir: cand.ir,
            prod_source_map: cand_sm,
            prod_map_specs: new_map_specs,
            debug_active: false,
            debug_ringbuf: nil,
            debug_select_ref: nil,
            debug_drain_ref: nil,
            debug_on_event: nil,
            pinned_maps: updated_pinned_maps,
            swap_count: state.swap_count + 1
        }

        meta = %{
          compile_us: cand.compile_us,
          swap_us: swap_us,
          link_update_us: link_update_us,
          total_us: total_us,
          swap_mode: swap_mode,
          reused_maps: Map.keys(reuse_map),
          old_prog_id: old_prog_id,
          new_prog_id: new_prog_info.id,
          link_id: primary_link_id(link_ids, new_link),
          link_ids: link_ids
        }

        {:reply, {:ok, meta}, new_state}

      {:error, _} = err ->
        # Transactional rollback: close failed candidate immediately; old links stay live
        Native.object_close(new_obj)
        {:reply, err, state}
    end
  end

  defp do_migrated_hot_swap(state, ctx) do
    %{
      cand: cand,
      cand_sm: cand_sm,
      new_obj: new_obj,
      new_progs: new_progs,
      new_maps: new_maps,
      new_internal_maps: new_internal_maps,
      requested_prog: requested_prog,
      swap_strategy: swap_strategy,
      autoload: autoload,
      inherited_globals: inherited_globals,
      explicit_globals: explicit_globals,
      merged_globals: merged_globals,
      prog_arrays: prog_arrays,
      opts: opts,
      old_prog_id: old_prog_id,
      t_swap: t_swap,
      t_total: t_total
    } = ctx

    prog_hint = requested_prog || first_prog_name(new_progs)

    with {:ok, old_specs} <- resolve_old_map_specs(state, opts),
         {:ok, new_specs} <- resolve_new_map_specs(cand, opts),
         plan_opts =
           Keyword.take(opts, [
             :defaults,
             :migrate_fns,
             :migrate_key_fns,
             :migrate_key_fn,
             :reconcile_mode
           ]),
         {:ok, plan} <- Migration.plan(old_specs, new_specs, plan_opts),
         {:ok, preload_targets} <-
           plan_hot_swap_attach_targets(state, new_progs, cand.ir, requested_prog),
         {:ok, enabled_progs} <-
           apply_preload_steps(new_obj, new_progs, %{
             autoload: autoload,
             attached_progs: Enum.map(preload_targets, &elem(&1, 0)),
             attach_targets: preload_targets,
             inherited_globals: inherited_globals,
             explicit_globals: explicit_globals,
             prog_arrays: prog_arrays
           }) do
      swap_box = :ets.new(:refract_swap_box, [:set, :private])

      callbacks = %{
        reuse_fd: fn obj, map_name, old_obj ->
          source =
            if map_name == state.ringbuf_map and state.ringbuf != nil do
              state.ringbuf
            else
              {old_obj, map_name}
            end

          BpfMap.reuse_fd(obj, map_name, source)
        end,
        load_new_obj: fn obj ->
          load_and_post_populate(obj, %{
            source_map: cand_sm,
            prog_hint: prog_hint,
            pids: state.pids,
            prog_arrays: prog_arrays
          })
        end,
        swap_links: fn obj ->
          case swap_all_links(state, obj, enabled_progs, cand.ir, requested_prog, swap_strategy) do
            {:ok, new_prog_name, new_link, new_pin_path, updated_links, link_update_us, swap_mode} ->
              :ets.insert(
                swap_box,
                {:swap, new_prog_name, new_link, new_pin_path, updated_links, link_update_us,
                 swap_mode}
              )

              :ok

            {:error, _} = err ->
              err
          end
        end,
        reopen_ringbuf: fn obj, map_name ->
          if map_name == state.ringbuf_map do
            case maybe_open_ringbuf(obj, map_name) do
              {:ok, new_rb, new_sel_ref} ->
                :ets.insert(swap_box, {:ringbuf, new_rb, new_sel_ref})
                :ok

              {:error, _} = err ->
                err
            end
          else
            :ok
          end
        end
      }

      exec_opts =
        opts
        |> Keyword.take([:reconcile_mode, :counter_fields, :batch_size])
        |> Keyword.put(:old_obj, state.object)
        |> Keyword.put(:new_obj, new_obj)

      try do
        case Migration.execute(plan, callbacks, exec_opts) do
          {:ok, mig_result} ->
            [
              {:swap, new_prog_name, new_link, new_pin_path, updated_links, link_update_us,
               swap_mode}
            ] =
              :ets.lookup(swap_box, :swap)

            {next_rb, next_sel_ref, next_drain_ref} =
              case :ets.lookup(swap_box, :ringbuf) do
                [{:ringbuf, new_rb, new_sel_ref}] ->
                  if state.ringbuf, do: RingBuf.close(state.ringbuf)
                  {new_rb, new_sel_ref, nil}

                [] ->
                  {state.ringbuf, state.select_ref, state.drain_ref}
              end

            swap_us = System.monotonic_time(:microsecond) - t_swap
            total_us = System.monotonic_time(:microsecond) - t_total

            updated_pinned_maps =
              refresh_pinned_maps_after_migration(
                state,
                new_obj,
                new_maps,
                new_internal_maps,
                mig_result
              )

            if state.debug_ringbuf, do: RingBuf.close(state.debug_ringbuf)
            Native.object_close(state.object)

            {:ok, new_prog_info} = Telemetry.prog_info(new_obj, new_prog_name)
            link_ids = collect_link_ids(updated_links, new_link)

            new_state = %{
              state
              | object: new_obj,
                link: new_link,
                pinned_link_path: new_pin_path,
                program_name: new_prog_name,
                programs: enabled_progs,
                internal_maps: new_internal_maps,
                globals: merged_globals,
                autoload: autoload,
                prog_arrays: prog_arrays,
                links: updated_links,
                ringbuf: next_rb,
                select_ref: next_sel_ref,
                drain_ref: next_drain_ref,
                maps: new_maps,
                module: cand.module || state.module,
                elf: cand.elf,
                ir: cand.ir,
                source_map: cand_sm,
                map_specs: new_specs,
                prod_elf: cand.elf,
                prod_ir: cand.ir,
                prod_source_map: cand_sm,
                prod_map_specs: new_specs,
                debug_active: false,
                debug_ringbuf: nil,
                debug_select_ref: nil,
                debug_drain_ref: nil,
                debug_on_event: nil,
                pinned_maps: updated_pinned_maps,
                swap_count: state.swap_count + 1
            }

            meta = %{
              compile_us: cand.compile_us,
              swap_us: swap_us,
              link_update_us: link_update_us,
              total_us: total_us,
              swap_mode: swap_mode,
              reused_maps: mig_result.reused,
              migration: mig_result,
              old_prog_id: old_prog_id,
              new_prog_id: new_prog_info.id,
              link_id: primary_link_id(link_ids, new_link),
              link_ids: link_ids
            }

            {:reply, {:ok, meta}, new_state}

          {:error, reason} ->
            case :ets.lookup(swap_box, :ringbuf) do
              [{:ringbuf, new_rb, _}] -> RingBuf.close(new_rb)
              [] -> :ok
            end

            Native.object_close(new_obj)
            {:reply, {:error, unwrap_migration_load_error(reason)}, state}
        end
      after
        :ets.delete(swap_box)
      end
    else
      {:error, _} = err ->
        Native.object_close(new_obj)
        {:reply, err, state}
    end
  end

  defp unwrap_migration_load_error({:load_failed, {errno, log}}) when is_binary(log),
    do: {errno, log}

  defp unwrap_migration_load_error(other), do: other

  defp use_migration?(opts) do
    Keyword.get(opts, :migrate, false) == true or
      Keyword.has_key?(opts, :map_specs) or
      Keyword.has_key?(opts, :old_map_specs) or
      Keyword.has_key?(opts, :new_map_specs) or
      Keyword.has_key?(opts, :migrate_fns) or
      Keyword.has_key?(opts, :migrate_key_fns) or
      Keyword.has_key?(opts, :migrate_key_fn) or
      Keyword.has_key?(opts, :defaults) or
      Keyword.has_key?(opts, :reconcile_mode)
  end

  defp resolve_old_map_specs(state, opts) do
    cond do
      Keyword.has_key?(opts, :old_map_specs) ->
        {:ok, Keyword.fetch!(opts, :old_map_specs)}

      state.map_specs != nil ->
        {:ok, state.map_specs}

      state.ir != nil ->
        {:ok, ir_to_map_specs(state.ir)}

      true ->
        introspect_map_specs(state.object, state.maps, state.internal_maps)
    end
  end

  defp resolve_new_map_specs(cand, opts) do
    cond do
      Keyword.has_key?(opts, :new_map_specs) ->
        {:ok, Keyword.fetch!(opts, :new_map_specs)}

      Keyword.has_key?(opts, :map_specs) ->
        {:ok, Keyword.fetch!(opts, :map_specs)}

      cand.ir != nil ->
        {:ok, ir_to_map_specs(cand.ir)}

      true ->
        {:error, :missing_map_specs_for_migration}
    end
  end

  defp ir_to_map_specs(nil), do: nil

  defp ir_to_map_specs(%IR.Module{maps: maps}) do
    Enum.map(maps, fn %MapDef{} = m ->
      case m.kind do
        :ringbuf ->
          Schema.map_spec(m.name, :ringbuf, max_entries: m.max_entries, flags: m.map_flags)

        kind ->
          Schema.map_spec(m.name, kind,
            key: ir_type_to_schema(m.key_type, m.key_size),
            value: ir_type_to_schema(m.value_type, m.value_size),
            max_entries: m.max_entries,
            flags: m.map_flags
          )
      end
    end)
  end

  defp ir_type_to_schema(type, _size)
       when type in [:bool, :u8, :u16, :u32, :u64, :i8, :i16, :i32, :i64, :lpm_ipv4, :none],
       do: type

  defp ir_type_to_schema({:bytes, n}, _size) when is_integer(n) and n > 0, do: {:bytes, n}
  defp ir_type_to_schema({:string, n}, _size) when is_integer(n) and n > 0, do: {:string, n}

  defp ir_type_to_schema({:array, elem, n}, _size) when is_integer(n) and n > 0,
    do: {:array, elem, n}

  defp ir_type_to_schema({:lpm_bytes, n}, _size) when is_integer(n) and n > 0, do: {:bytes, 4 + n}
  defp ir_type_to_schema(_other, 1), do: :u8
  defp ir_type_to_schema(_other, 2), do: :u16
  defp ir_type_to_schema(_other, 4), do: :u32
  defp ir_type_to_schema(_other, 8), do: :u64
  defp ir_type_to_schema(_other, n) when is_integer(n) and n > 0, do: {:bytes, n}
  defp ir_type_to_schema(_other, _), do: :none

  defp introspect_map_specs(object, maps, internal_maps) do
    maps
    |> Enum.reject(&internal_map?(&1, internal_maps))
    |> Enum.reduce_while({:ok, []}, fn mname, {:ok, acc} ->
      case BpfMap.info(object, mname) do
        {:ok, info} ->
          spec =
            case info.type do
              :ringbuf ->
                Schema.map_spec(mname, :ringbuf, max_entries: info.max_entries)

              type ->
                flags = if type == :lpm_trie, do: 1, else: 0

                Schema.map_spec(mname, type,
                  key: ir_type_to_schema(nil, info.key_size),
                  value: ir_type_to_schema(nil, info.value_size),
                  max_entries: info.max_entries,
                  flags: flags
                )
            end

          {:cont, {:ok, [spec | acc]}}

        {:error, _} = err ->
          {:halt, err}
      end
    end)
    |> case do
      {:ok, rev} -> {:ok, Enum.reverse(rev)}
      {:error, _} = err -> err
    end
  end

  defp refresh_pinned_maps_after_migration(
         %{pin_dir: nil, pinned_maps: pm},
         _new_obj,
         _new_maps,
         _new_internal_maps,
         _mig
       ),
       do: pm

  defp refresh_pinned_maps_after_migration(
         state,
         new_obj,
         new_maps,
         new_internal_maps,
         mig_result
       ) do
    migrated_names = MapSet.new(mig_result.migrated, & &1.name)

    kept_pinned =
      Enum.reduce(state.pinned_maps, %{}, fn {mname, mpath}, acc ->
        cond do
          MapSet.member?(migrated_names, mname) ->
            _ = BpfMap.unpin(state.object, mname, mpath)
            _ = File.rm(mpath)
            acc

          mname in mig_result.dropped ->
            _ = BpfMap.unpin(state.object, mname, mpath)
            _ = File.rm(mpath)
            acc

          true ->
            Map.put(acc, mname, mpath)
        end
      end)

    case pin_missing_maps(new_obj, new_maps, new_internal_maps, state.pin_dir, kept_pinned) do
      {:ok, all_pinned, _newly} -> all_pinned
      {:error, _} -> kept_pinned
    end
  end

  # ==================== Link & Hook Management ====================

  defp has_active_links?(state), do: state.link != nil or map_size(state.links) > 0

  defp swap_all_links(state, new_obj, enabled_progs, new_ir, requested_prog, swap_strategy) do
    with {:ok, raw_targets} <- build_swap_targets(state, enabled_progs, new_ir, requested_prog),
         {:ok, planned_targets} <- plan_swap_modes(raw_targets, swap_strategy) do
      t0 = System.monotonic_time(:microsecond)

      exec_res =
        Enum.reduce_while(planned_targets, {:ok, [], []}, fn target, {:ok, done, deferred_old} ->
          case execute_link_swap(target, state.object, new_obj) do
            {:ok, updated_entry, maybe_old_link, rollback_action} ->
              next_old =
                if maybe_old_link != nil, do: [maybe_old_link | deferred_old], else: deferred_old

              {:cont, {:ok, [{target.hook, updated_entry, rollback_action} | done], next_old}}

            {:error, _} = err ->
              rollback_link_swaps(done, state.object)
              {:halt, err}
          end
        end)

      with {:ok, done_rev, deferred_old} <- exec_res do
        Enum.each(deferred_old, &Link.destroy/1)
        elapsed_us = System.monotonic_time(:microsecond) - t0
        ordered = Enum.reverse(done_rev)

        updated_links =
          Map.new(ordered, fn {hook, entry, _rb} -> {hook, entry} end)

        {_first_hook, first_entry, _rb} = hd(ordered)

        modes = Enum.map(planned_targets, & &1.mode) |> Enum.uniq()
        summary_mode = if length(modes) == 1, do: hd(modes), else: :mixed

        {:ok, first_entry.program_name, first_entry.link, first_entry.pinned_path, updated_links,
         elapsed_us, summary_mode}
      end
    end
  end

  defp build_swap_targets(%{multi_hook: true, links: links}, enabled_progs, new_ir, _req) do
    links
    |> Map.to_list()
    |> Enum.reduce_while({:ok, []}, fn {hook_name, entry}, {:ok, acc} ->
      case resolve_hook_program_name(hook_name, new_ir, enabled_progs, entry.program_name) do
        {:ok, new_c_name} ->
          {:cont, {:ok, [%{hook: hook_name, entry: entry, new_c_name: new_c_name} | acc]}}

        {:error, _} = err ->
          {:halt, err}
      end
    end)
    |> case do
      {:ok, rev} -> {:ok, Enum.reverse(rev)}
      {:error, _} = err -> err
    end
  end

  defp build_swap_targets(state, enabled_progs, new_ir, requested_prog) do
    with {:ok, new_prog_name} <- resolve_program_name(requested_prog, enabled_progs, new_ir) do
      entry =
        case Map.fetch(state.links, :primary) do
          {:ok, existing} ->
            existing

          :error ->
            %{
              link: state.link,
              program_name: state.program_name,
              attach_spec: state.attach_spec,
              pinned_path: state.pinned_link_path
            }
        end

      {:ok, [%{hook: :primary, entry: entry, new_c_name: new_prog_name}]}
    end
  end

  defp plan_swap_modes(targets, swap_strategy) do
    targets
    |> Enum.reduce_while({:ok, []}, fn target, {:ok, acc} ->
      link_type =
        case target.entry.link && Link.info(target.entry.link) do
          {:ok, %{type: t}} -> t
          _ -> :unknown
        end

      case resolve_swap_mode(swap_strategy, link_type, target.entry.attach_spec) do
        {:ok, mode} -> {:cont, {:ok, [Map.put(target, :mode, mode) | acc]}}
        {:error, _} = err -> {:halt, err}
      end
    end)
    |> case do
      {:ok, rev} -> {:ok, Enum.reverse(rev)}
      {:error, _} = err -> err
    end
  end

  defp execute_link_swap(
         %{mode: :atomic, entry: entry, new_c_name: new_c_name},
         _old_obj,
         new_obj
       ) do
    case Link.update_program(entry.link, new_obj, new_c_name) do
      :ok ->
        updated = %{entry | program_name: new_c_name}
        {:ok, updated, nil, {:atomic, entry}}

      {:error, _} = err ->
        err
    end
  end

  defp execute_link_swap(
         %{mode: :overlap, entry: entry, new_c_name: new_c_name},
         _old_obj,
         new_obj
       ) do
    with {:ok, new_link} <- Link.attach(new_obj, new_c_name, entry.attach_spec),
         {:ok, new_pin_path} <- refresh_link_pin(entry.link, new_link, entry.pinned_path) do
      updated = %{entry | link: new_link, program_name: new_c_name, pinned_path: new_pin_path}
      {:ok, updated, entry.link, {:overlap, entry, new_link, new_pin_path}}
    else
      {:error, _} = err -> err
    end
  end

  defp execute_link_swap(
         %{mode: :replace, entry: entry, new_c_name: new_c_name},
         old_obj,
         new_obj
       ) do
    if entry.link && entry.pinned_path do
      _ = Link.unpin(entry.link, entry.pinned_path)
    end

    if entry.link, do: Link.destroy(entry.link)

    case Link.attach(new_obj, new_c_name, entry.attach_spec) do
      {:ok, new_link} ->
        case maybe_pin_link(new_link, entry.pinned_path) do
          {:ok, new_pin_path} ->
            updated = %{
              entry
              | link: new_link,
                program_name: new_c_name,
                pinned_path: new_pin_path
            }

            {:ok, updated, nil, {:replace, entry, new_link, new_pin_path}}

          {:error, _} = err ->
            Link.destroy(new_link)
            best_effort_reattach(old_obj, entry)
            err
        end

      {:error, _} = err ->
        best_effort_reattach(old_obj, entry)
        err
    end
  end

  defp refresh_link_pin(_old_link, _new_link, nil), do: {:ok, nil}

  defp refresh_link_pin(old_link, new_link, pin_path) when is_binary(pin_path) do
    if old_link, do: _ = Link.unpin(old_link, pin_path)
    _ = File.rm(pin_path)

    case Link.pin(new_link, pin_path) do
      :ok ->
        {:ok, pin_path}

      {:error, _} = err ->
        if old_link, do: _ = Link.pin(old_link, pin_path)
        Link.destroy(new_link)
        err
    end
  end

  defp rollback_link_swaps(done, old_obj) do
    Enum.each(done, fn {_hook, _updated, action} ->
      case action do
        {:atomic, old_entry} ->
          _ = Link.update_program(old_entry.link, old_obj, old_entry.program_name)

        {:overlap, old_entry, new_link, new_pin_path} ->
          if new_pin_path do
            _ = Link.unpin(new_link, new_pin_path)
            if old_entry.link, do: _ = Link.pin(old_entry.link, new_pin_path)
          end

          Link.destroy(new_link)

        {:replace, old_entry, new_link, new_pin_path} ->
          if new_pin_path, do: _ = Link.unpin(new_link, new_pin_path)
          Link.destroy(new_link)
          best_effort_reattach(old_obj, old_entry)
      end
    end)
  end

  defp best_effort_reattach(old_obj, old_entry) do
    case Link.attach(old_obj, old_entry.program_name, old_entry.attach_spec) do
      {:ok, restored} ->
        if old_entry.pinned_path, do: _ = Link.pin(restored, old_entry.pinned_path)
        :ok

      _ ->
        :ok
    end
  end

  defp normalize_hooks_opt(nil), do: {:ok, nil}
  defp normalize_hooks_opt([]), do: {:error, :empty_hooks}

  defp normalize_hooks_opt(hooks) when is_list(hooks) do
    if Keyword.keyword?(hooks) do
      {:ok, hooks}
    else
      {:error, {:invalid_hooks, hooks}}
    end
  end

  defp normalize_hooks_opt(hooks) when is_map(hooks) and map_size(hooks) > 0 do
    {:ok, Enum.sort_by(hooks, fn {k, _} -> to_string(k) end)}
  end

  defp normalize_hooks_opt(other), do: {:error, {:invalid_hooks, other}}

  defp resolve_targets(attach_spec, nil) do
    {base_target, pids} = Target.extract_pids(attach_spec)

    with {:ok, resolved} <- Target.resolve(base_target) do
      {:ok, resolved, nil, pids}
    end
  end

  defp resolve_targets(_attach_spec, hooks) when is_list(hooks) do
    hooks
    |> Enum.reduce_while({:ok, [], nil}, fn {hook_name, spec}, {:ok, acc, pids_acc} ->
      {base_target, tp_pids} = Target.extract_pids(spec)

      case Target.resolve(base_target) do
        {:ok, resolved} ->
          next_pids = merge_pids(pids_acc, tp_pids)
          {:cont, {:ok, [{hook_name, resolved} | acc], next_pids}}

        {:error, _} = err ->
          {:halt, err}
      end
    end)
    |> case do
      {:ok, rev, pids} -> {:ok, :none, Enum.reverse(rev), pids}
      {:error, _} = err -> err
    end
  end

  defp merge_pids(nil, nil), do: nil
  defp merge_pids(nil, pids), do: pids
  defp merge_pids(pids, nil), do: pids
  defp merge_pids(a, b), do: List.wrap(a) ++ List.wrap(b)

  defp normalize_pids(nil), do: {:ok, nil}
  defp normalize_pids(pid) when is_integer(pid) and pid > 0, do: {:ok, [pid]}

  defp normalize_pids(pids) when is_list(pids) do
    if Enum.all?(pids, &(is_integer(&1) and &1 > 0)) do
      {:ok, Enum.uniq(pids)}
    else
      {:error, {:invalid_pid_filter, pids}}
    end
  end

  defp normalize_pids(other), do: {:error, {:invalid_pid_filter, other}}

  defp extract_ir_pids(%IR.Module{programs: progs}) do
    pids =
      progs
      |> Enum.flat_map(fn %Program{meta: meta} ->
        case Map.get(meta || %{}, :pids) do
          list when is_list(list) -> list
          _ -> []
        end
      end)
      |> Enum.uniq()

    if pids == [], do: nil, else: pids
  end

  defp extract_ir_pids(_), do: nil

  defp maybe_apply_pid_filter(cand, nil, _compile_opts), do: {:ok, cand}

  defp maybe_apply_pid_filter(%{ir: %IR.Module{} = ir} = cand, pids, compile_opts)
       when is_list(pids) do
    has_tp? = Enum.any?(ir.programs, &match?(%Program{hook: {:tracepoint, _}}, &1))
    already_filtered? = Enum.any?(ir.maps, &(&1.name == IR.pid_filter_map_name()))

    if has_tp? and not already_filtered? do
      filtered_ir = IR.with_pid_filter(ir, pids: pids)

      compiler =
        if is_atom(cand.module) and not is_nil(cand.module) and
             function_exported?(cand.module, :__refract__, 1) do
          cand.module.__refract__(:compiler)
        else
          Compiler.Pure
        end

      merged_compile_opts = Keyword.merge(ir.compiler_opts || [], compile_opts)

      with {:ok, res} <- compiler.compile_ir(filtered_ir, merged_compile_opts) do
        {:ok,
         %{
           cand
           | elf: res.elf,
             ir: res.ir,
             source_map: Map.get(res, :source_map, %{}),
             compile_us: cand.compile_us + Map.get(res, :elapsed_us, 0)
         }}
      end
    else
      {:ok, cand}
    end
  end

  defp maybe_apply_pid_filter(cand, _pids, _compile_opts), do: {:ok, cand}

  defp maybe_populate_pid_filter(_obj, nil), do: :ok
  defp maybe_populate_pid_filter(_obj, []), do: :ok

  defp maybe_populate_pid_filter(obj, pids) when is_list(pids) do
    map_name = IR.pid_filter_map_name()

    Enum.reduce_while(pids, :ok, fn pid, :ok ->
      case BpfMap.update(
             obj,
             map_name,
             <<pid::little-unsigned-32>>,
             <<1::little-unsigned-32>>,
             :any
           ) do
        :ok -> {:cont, :ok}
        {:error, _} = err -> {:halt, err}
      end
    end)
  end

  defp resolve_hooks(hooks, ir, progs) do
    Enum.reduce_while(hooks, {:ok, []}, fn {hook_name, attach_spec}, {:ok, acc} ->
      case resolve_hook_program_name(hook_name, ir, progs, nil) do
        {:ok, c_name} -> {:cont, {:ok, [{hook_name, c_name, attach_spec} | acc]}}
        {:error, _} = err -> {:halt, err}
      end
    end)
    |> case do
      {:ok, rev} -> {:ok, Enum.reverse(rev)}
      {:error, _} = err -> err
    end
  end

  defp resolve_hook_program_name(hook_name, ir, progs, fallback_c_name) do
    name_str = to_string(hook_name)

    from_ir =
      case ir do
        %IR.Module{programs: ir_progs} ->
          Enum.find_value(ir_progs, fn %Program{name: n, c_name: cn} ->
            if n == hook_name or cn == name_str, do: cn
          end)

        _ ->
          nil
      end

    cond do
      is_binary(from_ir) and from_ir in progs ->
        {:ok, from_ir}

      name_str in progs ->
        {:ok, name_str}

      is_binary(fallback_c_name) and fallback_c_name in progs ->
        {:ok, fallback_c_name}

      true ->
        {:error, {:program_not_found, hook_name}}
    end
  end

  defp attach_multi_hooks(obj, resolved_hooks, _pin_dir) do
    res =
      Enum.reduce_while(resolved_hooks, {:ok, []}, fn {hook_name, c_name, attach_spec},
                                                      {:ok, acc} ->
        case Link.attach(obj, c_name, attach_spec) do
          {:ok, link} ->
            entry = %{
              link: link,
              program_name: c_name,
              attach_spec: attach_spec,
              pinned_path: nil
            }

            {:cont, {:ok, [{hook_name, entry} | acc]}}

          {:error, _} = err ->
            Enum.each(acc, fn {_h, e} -> if e.link, do: Link.destroy(e.link) end)
            {:halt, err}
        end
      end)

    case res do
      {:ok, rev} ->
        ordered = Enum.reverse(rev)
        {_first_hook, first_entry} = hd(ordered)
        {:ok, Map.new(ordered), first_entry}

      {:error, _} = err ->
        err
    end
  end

  defp attach_or_adopt_multi_hooks_pinned(obj, resolved_hooks, pin_dir) do
    res =
      Enum.reduce_while(resolved_hooks, {:ok, [], false}, fn {hook_name, c_name, attach_spec},
                                                             {:ok, acc, any_adopted} ->
        lpath = multi_link_pin_path(pin_dir, hook_name)

        attach_res =
          if attach_spec != :none and File.exists?(lpath) do
            with {:ok, link} <- Link.open_pinned(lpath) do
              case Link.update_program(link, obj, c_name) do
                :ok ->
                  {:ok, link, lpath, true}

                {:error, _} = err ->
                  Link.destroy(link)
                  err
              end
            end
          else
            with {:ok, link} <- Link.attach(obj, c_name, attach_spec) do
              case maybe_pin_link(link, lpath) do
                {:ok, pinned} ->
                  {:ok, link, pinned, false}

                {:error, _} = err ->
                  if link, do: Link.destroy(link)
                  err
              end
            end
          end

        case attach_res do
          {:ok, link, pinned, adopted?} ->
            entry = %{
              link: link,
              program_name: c_name,
              attach_spec: attach_spec,
              pinned_path: pinned
            }

            {:cont, {:ok, [{hook_name, entry, adopted?} | acc], any_adopted or adopted?}}

          {:error, _} = err ->
            Enum.each(acc, fn {_h, e, was_adopted} ->
              if !was_adopted && e.link && e.pinned_path do
                _ = Link.unpin(e.link, e.pinned_path)
              end

              if e.link, do: Link.destroy(e.link)
            end)

            {:halt, err}
        end
      end)

    case res do
      {:ok, rev, any_adopted} ->
        ordered = rev |> Enum.reverse() |> Enum.map(fn {h, e, _} -> {h, e} end)
        {_first_hook, first_entry} = hd(ordered)
        {:ok, Map.new(ordered), first_entry, any_adopted}

      {:error, _} = err ->
        err
    end
  end

  defp destroy_links_map(links_map) do
    Enum.each(links_map, fn {_hook, entry} ->
      if entry.link, do: Link.destroy(entry.link)
    end)
  end

  defp collect_link_ids(links_map, _primary_link) when map_size(links_map) > 0 do
    Map.new(links_map, fn {hook, entry} ->
      id =
        if entry.link do
          case Link.info(entry.link) do
            {:ok, %{id: id}} -> id
            _ -> nil
          end
        else
          nil
        end

      {hook, id}
    end)
  end

  defp collect_link_ids(_links_map, primary_link) do
    case primary_link && Link.info(primary_link) do
      {:ok, %{id: id}} -> %{primary: id}
      _ -> %{}
    end
  end

  defp primary_link_id(link_ids, primary_link) do
    case primary_link && Link.info(primary_link) do
      {:ok, %{id: id}} -> id
      _ -> link_ids |> Map.values() |> Enum.find(&is_integer/1)
    end
  end

  defp resolve_dump_program(nil, state), do: state.program_name

  defp resolve_dump_program(prog_or_hook, state) do
    case Map.fetch(state.links, prog_or_hook) do
      {:ok, %{program_name: c_name}} ->
        c_name

      :error ->
        case resolve_hook_program_name(prog_or_hook, state.ir, state.programs, nil) do
          {:ok, c_name} -> c_name
          {:error, _} -> to_string(prog_or_hook)
        end
    end
  end

  # ==================== Diagnostics, Drops, & Validation Helpers ====================

  defp load_object_with_diagnostics(obj, source_map, prog_hint) do
    case Native.object_load(obj) do
      :ok ->
        :ok

      {:error, {errno, log}}
      when is_binary(log) and is_map(source_map) and map_size(source_map) > 0 ->
        opts = if is_binary(prog_hint), do: [program: prog_hint], else: []
        {:error, {errno, Diagnostics.format_verifier_error(log, source_map, opts)}}

      {:error, _} = err ->
        err
    end
  end

  defp read_ringbuf_drops(object, maps) do
    Enum.reduce(maps, %{}, fn
      @drop_counter_prefix <> stream_name = drop_map, acc ->
        case BpfMap.lookup_percpu_sum_u64(object, drop_map, <<0::little-32>>) do
          {:ok, total} ->
            Map.put(acc, stream_name, total)

          {:error, _} ->
            case BpfMap.lookup(object, drop_map, <<0::little-32>>) do
              {:ok, <<total::little-unsigned-64>>} -> Map.put(acc, stream_name, total)
              _ -> acc
            end

          :not_found ->
            Map.put(acc, stream_name, 0)
        end

      _other, acc ->
        acc
    end)
  end

  defp build_compatible_reuse_map(state, target_ir, new_maps, new_internal_maps) do
    old_by_name =
      case state.ir do
        %IR.Module{maps: mdefs} -> Map.new(mdefs, &{&1.name, &1})
        _ -> %{}
      end

    new_by_name =
      case target_ir do
        %IR.Module{maps: mdefs} -> Map.new(mdefs, &{&1.name, &1})
        _ -> %{}
      end

    old_set = MapSet.new(state.maps)

    new_maps
    |> Enum.filter(fn mname ->
      MapSet.member?(old_set, mname) and
        not internal_map?(mname, new_internal_maps) and
        not internal_map?(mname, state.internal_maps) and
        mname != @debug_ringbuf_name and
        mname != @drop_counter_prefix <> @debug_ringbuf_name and
        compatible_ir_map_defs?(Map.get(old_by_name, mname), Map.get(new_by_name, mname))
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
  end

  defp compatible_ir_map_defs?(%MapDef{} = a, %MapDef{} = b) do
    a.kind == b.kind and
      a.key_size == b.key_size and
      a.value_size == b.value_size and
      a.max_entries == b.max_entries and
      a.map_flags == b.map_flags
  end

  defp compatible_ir_map_defs?(_, _), do: true

  defp validate_ringbuf_opts(mode, max_events, max_bytes) do
    cond do
      mode not in [:list, :packed] ->
        {:error, {:invalid_ringbuf_mode, mode}}

      not (is_integer(max_events) and max_events > 0) ->
        {:error, {:invalid_ringbuf_max_events, max_events}}

      not (is_integer(max_bytes) and max_bytes > 0) ->
        {:error, {:invalid_ringbuf_max_bytes, max_bytes}}

      true ->
        :ok
    end
  end

  defp validate_pin_dir(nil), do: :ok
  defp validate_pin_dir(dir) when is_binary(dir) and byte_size(dir) > 0, do: :ok
  defp validate_pin_dir(other), do: {:error, {:invalid_pin_dir, other}}

  defp validate_swap_strategy(strategy) when strategy in @valid_swap_strategies, do: :ok
  defp validate_swap_strategy(other), do: {:error, {:invalid_swap_strategy, other}}

  defp maybe_put_bpf_token(open_opts, nil), do: open_opts

  defp maybe_put_bpf_token(open_opts, token_path)
       when is_map(open_opts) and is_binary(token_path) do
    Map.put(open_opts, :bpf_token_path, token_path)
  end

  defp maybe_put_bpf_token(open_opts, _), do: open_opts

  defp extract_internal_maps_set(open_info) when is_map(open_info) do
    open_info
    |> Map.get(:internal_maps, [])
    |> MapSet.new()
  end

  defp active_attached_progs(state) do
    if map_size(state.links) > 0 do
      state.links
      |> Map.values()
      |> Enum.map(& &1.program_name)
      |> Enum.uniq()
    else
      if is_binary(state.program_name), do: [state.program_name], else: []
    end
  end

  # ==================== Unified Pre-Load & Post-Load Pipeline ====================

  defp plan_single_attach_targets(nil, progs, _ir, attach_spec)
       when attach_spec in [:auto, :none] do
    {:ok, progs, []}
  end

  defp plan_single_attach_targets(requested_prog, progs, ir, attach_spec) do
    with {:ok, prog_name} <- resolve_program_name(requested_prog, progs, ir) do
      targets = if attach_spec in [:auto, :none], do: [], else: [{prog_name, attach_spec}]
      {:ok, [prog_name], targets}
    end
  end

  defp plan_hot_swap_attach_targets(%{multi_hook: true, links: links}, new_progs, new_ir, _req) do
    links
    |> Map.to_list()
    |> Enum.reduce_while({:ok, []}, fn {hook_name, entry}, {:ok, acc} ->
      case resolve_hook_program_name(hook_name, new_ir, new_progs, entry.program_name) do
        {:ok, new_c_name} -> {:cont, {:ok, [{new_c_name, entry.attach_spec} | acc]}}
        {:error, _} = err -> {:halt, err}
      end
    end)
    |> case do
      {:ok, rev} -> {:ok, Enum.reverse(rev)}
      {:error, _} = err -> err
    end
  end

  defp plan_hot_swap_attach_targets(state, new_progs, new_ir, requested_prog) do
    with {:ok, new_prog_name} <- resolve_program_name(requested_prog, new_progs, new_ir) do
      {:ok, [{new_prog_name, state.attach_spec}]}
    end
  end

  defp prepare_and_load_object(obj, progs, preload_cfg, load_cfg) do
    with {:ok, enabled_progs} <- apply_preload_steps(obj, progs, preload_cfg),
         :ok <- apply_map_reuse(obj, Map.get(preload_cfg, :reuse_maps, %{})),
         :ok <- load_and_post_populate(obj, load_cfg) do
      {:ok, enabled_progs}
    end
  end

  defp apply_preload_steps(obj, progs, preload_cfg) do
    autoload = Map.get(preload_cfg, :autoload, :all)
    attached_progs = Map.get(preload_cfg, :attached_progs, progs)
    prog_arrays = Map.get(preload_cfg, :prog_arrays, %{})
    attach_targets = Map.get(preload_cfg, :attach_targets, [])

    with {:ok, enabled_progs} <-
           apply_autoload(obj, progs, autoload, attached_progs, prog_arrays),
         :ok <- apply_attach_targets(obj, attach_targets, enabled_progs),
         :ok <- apply_preload_globals(obj, preload_cfg) do
      {:ok, enabled_progs}
    end
  end

  defp load_and_post_populate(obj, load_cfg) do
    with :ok <-
           load_object_with_diagnostics(
             obj,
             Map.get(load_cfg, :source_map, %{}),
             Map.get(load_cfg, :prog_hint)
           ),
         :ok <- maybe_populate_pid_filter(obj, Map.get(load_cfg, :pids)),
         :ok <- apply_prog_arrays(obj, Map.get(load_cfg, :prog_arrays, %{})) do
      :ok
    end
  end

  defp apply_autoload(_obj, progs, :all, _attached_progs, _prog_arrays), do: {:ok, progs}

  defp apply_autoload(obj, progs, :attached_only, attached_progs, prog_arrays) do
    keep = MapSet.new(attached_progs ++ prog_array_callees(prog_arrays))
    apply_autoload_decisions(obj, progs, fn p -> MapSet.member?(keep, p) end)
  end

  defp apply_autoload(obj, progs, list, _attached_progs, _prog_arrays) when is_list(list) do
    keep = MapSet.new(list, &to_string/1)
    apply_autoload_decisions(obj, progs, fn p -> MapSet.member?(keep, p) end)
  end

  defp apply_autoload(obj, progs, map, _attached_progs, _prog_arrays) when is_map(map) do
    normalized = Map.new(map, fn {k, v} -> {to_string(k), v} end)

    caps =
      if Enum.any?(Map.values(normalized), &(not is_boolean(&1))) do
        case Probe.capabilities() do
          {:ok, c} -> c
          _ -> %{}
        end
      else
        %{}
      end

    decisions =
      Enum.reduce_while(progs, {:ok, []}, fn pname, {:ok, acc} ->
        case eval_autoload_rule(Map.get(normalized, pname, true), caps) do
          {:ok, bool} -> {:cont, {:ok, [{pname, bool} | acc]}}
          {:error, _} = err -> {:halt, err}
        end
      end)

    with {:ok, pairs_rev} <- decisions do
      pairs = Enum.reverse(pairs_rev)
      apply_autoload_pairs(obj, pairs)
    end
  end

  defp apply_autoload(obj, progs, fun, _attached_progs, _prog_arrays) when is_function(fun, 2) do
    caps =
      case Probe.capabilities() do
        {:ok, c} -> c
        _ -> %{}
      end

    apply_autoload_decisions(obj, progs, fn p -> !!fun.(p, caps) end)
  end

  defp apply_autoload(obj, progs, fun, _attached_progs, _prog_arrays) when is_function(fun, 1) do
    apply_autoload_decisions(obj, progs, fn p -> !!fun.(p) end)
  end

  defp apply_autoload(_obj, _progs, other, _attached_progs, _prog_arrays),
    do: {:error, {:invalid_autoload, other}}

  defp eval_autoload_rule(bool, _caps) when is_boolean(bool), do: {:ok, bool}

  defp eval_autoload_rule({:when_supported, feature}, caps) when is_atom(feature),
    do: {:ok, Probe.check_requirement(caps, feature) == :ok}

  defp eval_autoload_rule({:when_unsupported, feature}, caps) when is_atom(feature),
    do: {:ok, Probe.check_requirement(caps, feature) != :ok}

  defp eval_autoload_rule([when_supported: feature], caps) when is_atom(feature),
    do: {:ok, Probe.check_requirement(caps, feature) == :ok}

  defp eval_autoload_rule([when_unsupported: feature], caps) when is_atom(feature),
    do: {:ok, Probe.check_requirement(caps, feature) != :ok}

  defp eval_autoload_rule(other, _caps), do: {:error, {:invalid_autoload_rule, other}}

  defp apply_autoload_decisions(obj, progs, pred) do
    pairs = Enum.map(progs, fn p -> {p, !!pred.(p)} end)
    apply_autoload_pairs(obj, pairs)
  end

  defp apply_autoload_pairs(obj, pairs) do
    res =
      Enum.reduce_while(pairs, {:ok, []}, fn {pname, enabled?}, {:ok, acc} ->
        if enabled? do
          {:cont, {:ok, [pname | acc]}}
        else
          case Native.prog_set_autoload(obj, pname, false) do
            :ok -> {:cont, {:ok, acc}}
            {:error, _} = err -> {:halt, err}
          end
        end
      end)

    case res do
      {:ok, []} -> {:error, :no_autoloaded_programs}
      {:ok, enabled_rev} -> {:ok, Enum.reverse(enabled_rev)}
      {:error, _} = err -> err
    end
  end

  defp apply_attach_targets(_obj, [], _enabled_progs), do: :ok

  defp apply_attach_targets(obj, attach_targets, enabled_progs) do
    enabled_set = MapSet.new(enabled_progs)

    Enum.reduce_while(attach_targets, :ok, fn {prog_name, attach_spec}, :ok ->
      if not MapSet.member?(enabled_set, prog_name) do
        {:cont, :ok}
      else
        case Target.preload_attach_target(attach_spec) do
          :none ->
            {:cont, :ok}

          {:ok, {target_fd, fn_name}} ->
            case Link.set_attach_target(obj, prog_name, target_fd, fn_name) do
              :ok -> {:cont, :ok}
              {:error, _} = err -> {:halt, err}
            end

          {:error, _} = err ->
            {:halt, err}
        end
      end
    end)
  end

  defp apply_preload_globals(obj, %{inherited_globals: inherited, explicit_globals: explicit}) do
    cond do
      map_size(inherited) == 0 and map_size(explicit) == 0 ->
        :ok

      map_size(inherited) == 0 ->
        Globals.apply_globals(obj, explicit)

      true ->
        case Globals.list(obj) do
          {:ok, vars} ->
            known = MapSet.new(vars, & &1.name)
            kept_inherited = Map.filter(inherited, fn {k, _v} -> MapSet.member?(known, k) end)
            combined = Map.merge(kept_inherited, explicit)

            if map_size(combined) == 0 do
              :ok
            else
              Globals.apply_globals(obj, combined)
            end

          {:error, _} = err ->
            if map_size(explicit) == 0, do: :ok, else: err
        end
    end
  end

  defp apply_preload_globals(obj, %{globals: globals} = cfg) when is_map(globals) do
    if map_size(globals) == 0 do
      :ok
    else
      Globals.apply_globals(obj, globals,
        ignore_unknown: Map.get(cfg, :globals_ignore_unknown, false)
      )
    end
  end

  defp apply_preload_globals(_obj, _cfg), do: :ok

  defp normalize_prog_arrays(nil), do: {:ok, %{}}
  defp normalize_prog_arrays(map) when is_map(map) and map_size(map) == 0, do: {:ok, %{}}

  defp normalize_prog_arrays(entries) when is_map(entries) or is_list(entries) do
    entries
    |> Enum.reduce_while({:ok, %{}}, fn
      {map_name, slots}, {:ok, acc}
      when (is_binary(map_name) or is_atom(map_name)) and (is_map(slots) or is_list(slots)) ->
        case normalize_prog_array_slots(slots) do
          {:ok, norm_slots} -> {:cont, {:ok, Map.put(acc, to_string(map_name), norm_slots)}}
          {:error, _} = err -> {:halt, err}
        end

      other, _acc ->
        {:halt, {:error, {:invalid_prog_arrays, other}}}
    end)
  end

  defp normalize_prog_arrays(other), do: {:error, {:invalid_prog_arrays, other}}

  defp normalize_prog_array_slots(slots) do
    Enum.reduce_while(slots, {:ok, %{}}, fn
      {slot, ref}, {:ok, acc} when is_integer(slot) and slot >= 0 and slot <= 0xFFFFFFFF ->
        case normalize_prog_ref(ref) do
          {:ok, norm_ref} -> {:cont, {:ok, Map.put(acc, slot, norm_ref)}}
          {:error, _} = err -> {:halt, err}
        end

      other, _acc ->
        {:halt, {:error, {:invalid_prog_array_slot, other}}}
    end)
  end

  defp normalize_prog_ref(name) when is_binary(name) and byte_size(name) > 0, do: {:ok, name}

  defp normalize_prog_ref(name) when is_atom(name) and not is_nil(name) and not is_boolean(name),
    do: {:ok, Atom.to_string(name)}

  defp normalize_prog_ref(fd) when is_integer(fd) and fd > 0, do: {:ok, fd}

  defp normalize_prog_ref({target, name})
       when (is_reference(target) or is_pid(target) or is_atom(target)) and
              (is_binary(name) or is_atom(name)) do
    {:ok, {target, to_string(name)}}
  end

  defp normalize_prog_ref(other), do: {:error, {:invalid_prog_ref, other}}

  defp prog_array_callees(prog_arrays) when is_map(prog_arrays) do
    prog_arrays
    |> Map.values()
    |> Enum.flat_map(&Map.values/1)
    |> Enum.filter(&is_binary/1)
    |> Enum.uniq()
  end

  defp prog_array_callees(_), do: []

  defp apply_prog_arrays(_obj, prog_arrays) when map_size(prog_arrays) == 0, do: :ok

  defp apply_prog_arrays(obj, prog_arrays) do
    Enum.reduce_while(prog_arrays, :ok, fn {map_name, slots}, :ok ->
      slot_res =
        Enum.reduce_while(slots, :ok, fn {slot, ref}, :ok ->
          case resolve_obj_prog_ref(obj, ref) do
            {:ok, resolved} ->
              case BpfMap.put_prog(obj, map_name, slot, resolved) do
                :ok -> {:cont, :ok}
                {:error, _} = err -> {:halt, err}
              end

            {:error, _} = err ->
              {:halt, err}
          end
        end)

      case slot_res do
        :ok -> {:cont, :ok}
        {:error, _} = err -> {:halt, err}
      end
    end)
  end

  defp resolve_obj_prog_ref(obj, name) when is_binary(name), do: {:ok, {obj, name}}
  defp resolve_obj_prog_ref(_obj, fd) when is_integer(fd) and fd > 0, do: {:ok, fd}
  defp resolve_obj_prog_ref(_obj, {ref, name}) when is_reference(ref), do: {:ok, {ref, name}}

  defp resolve_obj_prog_ref(_obj, {server, name}) when is_pid(server) or is_atom(server) do
    prog_fd(server, name)
  end

  defp resolve_obj_prog_ref(_obj, other), do: {:error, {:invalid_prog_ref, other}}

  defp resolve_server_prog_ref(state, name) when is_binary(name), do: {state.object, name}

  defp resolve_server_prog_ref(state, name)
       when is_atom(name) and not is_nil(name) and not is_boolean(name) do
    {state.object, resolve_dump_program(name, state)}
  end

  defp resolve_server_prog_ref(_state, {server, name}) when is_pid(server) or is_atom(server) do
    case prog_fd(server, name) do
      {:ok, fd} -> fd
      other -> other
    end
  end

  defp resolve_server_prog_ref(_state, other), do: other

  defp attach_single_or_auto(obj, nil, enabled_progs, %{attach_spec: :auto} = cfg) do
    callees = MapSet.new(prog_array_callees(cfg.prog_arrays))
    attachable = Enum.reject(enabled_progs, &MapSet.member?(callees, &1))

    case attachable do
      [] ->
        {:error, :no_programs_to_attach}

      [single_prog] ->
        with {:ok, link} <- Link.attach(obj, single_prog, :auto) do
          links_map = %{
            primary: %{
              link: link,
              program_name: single_prog,
              attach_spec: :auto,
              pinned_path: nil
            }
          }

          {:ok, single_prog, link, links_map, false}
        end

      many_progs ->
        res =
          Enum.reduce_while(many_progs, {:ok, []}, fn pname, {:ok, acc} ->
            case Link.attach(obj, pname, :auto) do
              {:ok, link} ->
                entry = %{
                  link: link,
                  program_name: pname,
                  attach_spec: :auto,
                  pinned_path: nil
                }

                {:cont, {:ok, [{pname, entry} | acc]}}

              {:error, _} = err ->
                Enum.each(acc, fn {_k, e} -> if e.link, do: Link.destroy(e.link) end)
                {:halt, err}
            end
          end)

        with {:ok, rev} <- res do
          ordered = Enum.reverse(rev)
          {_first_name, first_entry} = hd(ordered)
          {:ok, first_entry.program_name, first_entry.link, Map.new(ordered), true}
        end
    end
  end

  defp attach_single_or_auto(obj, requested_prog, enabled_progs, cfg) do
    with {:ok, prog_name} <- resolve_program_name(requested_prog, enabled_progs, cfg.ir),
         {:ok, link} <- Link.attach(obj, prog_name, cfg.attach_spec) do
      links_map =
        if link do
          %{
            primary: %{
              link: link,
              program_name: prog_name,
              attach_spec: cfg.attach_spec,
              pinned_path: nil
            }
          }
        else
          %{}
        end

      {:ok, prog_name, link, links_map, false}
    end
  end

  defp link_pin_path(pin_dir), do: Path.join(pin_dir, "link")

  defp multi_link_pin_path(pin_dir, hook_name),
    do: Path.join(pin_dir, "link_" <> to_string(hook_name))

  defp map_pin_path(pin_dir, mname), do: Path.join(pin_dir, "map_" <> mname)

  defp maybe_pin_link(nil, _path), do: {:ok, nil}
  defp maybe_pin_link(_link, nil), do: {:ok, nil}

  defp maybe_pin_link(link, path) do
    case Link.pin(link, path) do
      :ok -> {:ok, path}
      {:error, _} = err -> err
    end
  end

  defp open_existing_pinned_maps(pin_dir, maps, internal_maps, explicit_reuse) do
    maps
    |> Enum.reject(&internal_map?(&1, internal_maps))
    |> Enum.reduce_while({:ok, %{}, [], %{}}, fn mname, {:ok, reuse_acc, pmaps_acc, pinned_acc} ->
      mpath = map_pin_path(pin_dir, mname)

      if Map.has_key?(explicit_reuse, mname) or not File.exists?(mpath) do
        {:cont, {:ok, reuse_acc, pmaps_acc, pinned_acc}}
      else
        case BpfMap.open_pinned(mpath) do
          {:ok, pmap} ->
            {:cont,
             {:ok, Map.put(reuse_acc, mname, pmap), [pmap | pmaps_acc],
              Map.put(pinned_acc, mname, mpath)}}

          {:error, _} = err ->
            Enum.each(pmaps_acc, &BpfMap.close/1)
            {:halt, err}
        end
      end
    end)
  end

  defp pin_missing_maps(obj, maps, internal_maps, pin_dir, existing_pinned_maps) do
    maps
    |> Enum.reject(&internal_map?(&1, internal_maps))
    |> Enum.reduce_while({:ok, existing_pinned_maps, []}, fn mname,
                                                             {:ok, pinned_acc, newly_acc} ->
      if Map.has_key?(pinned_acc, mname) do
        {:cont, {:ok, pinned_acc, newly_acc}}
      else
        mpath = map_pin_path(pin_dir, mname)

        case BpfMap.pin(obj, mname, mpath) do
          :ok ->
            {:cont, {:ok, Map.put(pinned_acc, mname, mpath), [{mname, mpath} | newly_acc]}}

          {:error, _} = err ->
            rollback_pinned_maps(obj, newly_acc)
            {:halt, err}
        end
      end
    end)
  end

  defp rollback_pinned_maps(obj, newly_pinned_maps) do
    Enum.each(newly_pinned_maps, fn {mname, mpath} ->
      _ = BpfMap.unpin(obj, mname, mpath)
    end)
  end

  defp normalize_source(mod) when is_atom(mod) and not is_nil(mod) and not is_boolean(mod),
    do: [module: mod]

  defp normalize_source(%IR.Module{} = ir), do: [ir: ir]

  defp normalize_source(%{elf: bin} = compiled) when is_binary(bin) do
    [
      elf: bin,
      ir: Map.get(compiled, :ir),
      source_map: Map.get(compiled, :source_map, %{})
    ]
  end

  defp normalize_source(bin) when is_binary(bin), do: [elf: bin]
  defp normalize_source({:elf, bin}) when is_binary(bin), do: [elf: bin]
  defp normalize_source({:c, src}) when is_binary(src), do: [c_source: src]
  defp normalize_source({:c_source, src}) when is_binary(src), do: [c_source: src]
  defp normalize_source({:pure_spec, spec}) when is_map(spec), do: [pure_spec: spec]
  defp normalize_source(opts) when is_list(opts), do: opts

  defp compile_source(opts, compile_opts) do
    cond do
      is_atom(opts[:module]) and not is_nil(opts[:module]) ->
        mod = opts[:module]
        Code.ensure_loaded!(mod)

        if function_exported?(mod, :__refract__, 1) do
          {:ok,
           %{
             elf: mod.__refract__(:elf),
             compile_us: 0,
             module: mod,
             ir: IR.normalize(mod.__refract__(:ir)),
             source_map: mod.__refract__(:source_map)
           }}
        else
          {:error, {:not_a_refract_module, mod}}
        end

      match?(%IR.Module{}, opts[:ir]) and not is_binary(opts[:elf]) ->
        with {:ok, res} <- Compiler.Pure.compile_ir(opts[:ir], compile_opts) do
          {:ok,
           %{
             elf: res.elf,
             compile_us: res.elapsed_us,
             module: opts[:ir].module,
             ir: res.ir,
             source_map: res.source_map
           }}
        end

      is_binary(opts[:elf]) ->
        {:ok,
         %{
           elf: opts[:elf],
           compile_us: 0,
           module: nil,
           ir: opts[:ir],
           source_map: opts[:source_map] || %{}
         }}

      is_binary(opts[:c_source]) ->
        with {:ok, elf, us} <- Refract.compile_c_timed(opts[:c_source], compile_opts) do
          {:ok, %{elf: elf, compile_us: us, module: nil, ir: nil, source_map: %{}}}
        end

      is_binary(opts[:c]) ->
        with {:ok, elf, us} <- Refract.compile_c_timed(opts[:c], compile_opts) do
          {:ok, %{elf: elf, compile_us: us, module: nil, ir: nil, source_map: %{}}}
        end

      is_map(opts[:pure_spec]) ->
        with {:ok, elf, us} <- Compiler.Pure.compile_timed(opts[:pure_spec]) do
          {:ok, %{elf: elf, compile_us: us, module: nil, ir: nil, source_map: %{}}}
        end

      true ->
        {:error, :missing_program_source}
    end
  end

  defp first_prog_name([first | _]), do: first
  defp first_prog_name(_), do: nil

  defp resolve_program_name(nil, [first | _], _ir), do: {:ok, first}
  defp resolve_program_name(nil, [], _ir), do: {:error, :no_programs_in_object}

  defp resolve_program_name(name, progs, ir) when is_atom(name) do
    resolve_hook_program_name(name, ir, progs, nil)
  end

  defp resolve_program_name(name, progs, _ir) when is_binary(name) do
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

  defp build_hot_swap_reuse(state, new_maps, new_internal_maps, opts) do
    case Keyword.fetch(opts, :reuse_maps) do
      {:ok, explicit} when is_map(explicit) ->
        explicit

      :error ->
        if Keyword.get(opts, :auto_reuse_maps, true) do
          old_set = MapSet.new(state.maps)

          new_maps
          |> Enum.filter(fn mname ->
            MapSet.member?(old_set, mname) and
              not internal_map?(mname, new_internal_maps) and
              not internal_map?(mname, state.internal_maps)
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

  defp internal_map?(name, %MapSet{} = internal_maps) do
    MapSet.member?(internal_maps, name) or internal_data_map?(name)
  end

  defp internal_map?(name, _), do: internal_data_map?(name)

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

  defp dispatch_packed(nil, _count, _packed_bin), do: :ok

  defp dispatch_packed(fun, _count, packed_bin) when is_function(fun, 1) do
    fun.(packed_bin)
  end

  defp dispatch_packed(fun, count, packed_bin) when is_function(fun, 2) do
    fun.(count, packed_bin)
  end

  defp dispatch_packed({pid, tag}, count, packed_bin) when is_pid(pid) do
    send(pid, {tag, count, packed_bin})
  end
end
