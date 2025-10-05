defmodule Refract.Server do
  @moduledoc """
  OTP GenServer owning a live eBPF object, link, optional `enif_select` ring
  buffer, and optional kernel runtime stats guard.

  Provides:
    * Zero-polling kernel ring buffer event delivery via `enif_select` with
      bounded draining (`:list` or `:packed` mode) and cooperative BEAM
      scheduler yielding under overload
    * Transactional state-preserving atomic hot-swap (`Refract.Map.reuse_fd/3` +
      `Refract.Link.update_program/3`) with automatic rollback on verifier failure
    * Optional `/sys/fs/bpf` pinning and zero-packet-drop crash/restart takeover
    * Dynamic runtime toggling of `BPF_STATS_RUN_TIME` (`enable_stats: false`
      by default)
    * Crash-safe automatic teardown for unpinned resources via BEAM resource
      destructors and `ERL_NIF_SELECT_STOP`
  """

  use GenServer

  alias Refract.Compiler
  alias Refract.Link
  alias Refract.Map, as: BpfMap
  alias Refract.Native
  alias Refract.RingBuf
  alias Refract.Telemetry

  @default_ringbuf_max_events 512
  @default_ringbuf_max_bytes 262_144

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
    * `:elf` | `:pure_spec` | `:c` | `:c_source` - program source (required;
      `:c` / `:c_source` requires the optional `:refract_c` package)
    * `:program` - program function name (defaults to first program in object)
    * `:attach` - `{:xdp, ifname_or_index}` | `{:tcx, ifname_or_index, :ingress | :egress}`
      | `{:tracepoint, category, name}` | `:none`
    * `:ringbuf_map` - optional ringbuf map name to stream via `enif_select`
    * `:ringbuf_mode` - `:list` (default) or `:packed`
    * `:ringbuf_max_events` - max samples drained per NIF call (default `512`)
    * `:ringbuf_max_bytes` - byte soft-cap per `:packed` drain (default `262_144`)
    * `:on_event` - callback for drained events:
      - in `:list` mode: `fn(event_bin) -> any()` or `{pid, tag}` (sends `{tag, events}`)
      - in `:packed` mode: `fn(packed_bin) -> any()`, `fn(count, packed_bin) -> any()`,
        or `{pid, tag}` (sends `{tag, count, packed_bin}`)
    * `:enable_stats` - enable kernel `BPF_STATS_RUN_TIME` on start (default `false`)
    * `:pin_dir` - optional `/sys/fs/bpf/...` directory for pinning link + maps
      and zero-packet-drop crash/restart adoption
    * `:reuse_maps` - map of `%{map_name => fd_or_source}` before load
    * `:open_opts` - map passed to `object_open_mem/2`
    * `:compile_opts` - keyword opts forwarded to the optional `:refract_c` compiler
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
  Returns live program, link, map, ringbuf, stats, pinning, and hot-swap telemetry.
  """
  def status(server, timeout \\ 5_000), do: GenServer.call(server, :status, timeout)

  @doc """
  Transactionally compiles, loads, reuses shared maps, and atomically swaps
  the running program on the active `bpf_link` via `BPF_LINK_UPDATE`.
  """
  def hot_swap(server, source, opts \\ []),
    do: GenServer.call(server, {:hot_swap, source, opts}, Keyword.get(opts, :timeout, 15_000))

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
  Stops the server and releases local handles.

  For unpinned servers this immediately detaches the kernel link and frees maps.
  For pinned servers (`:pin_dir`), pinned kernel links and maps remain active
  for takeover until `unpin_and_stop/1..2` is called.
  """
  def stop(server, reason \\ :normal), do: GenServer.stop(server, reason)

  @doc """
  Unpins any pinned link and maps under `:pin_dir`, removes the pin directory
  if empty, and stops the server so the kernel detaches the link immediately.
  """
  def unpin_and_stop(server, reason \\ :normal) do
    :ok = GenServer.call(server, :unpin)
    GenServer.stop(server, reason)
  end

  @impl true
  def init(opts) do
    compile_opts = Keyword.get(opts, :compile_opts, [])
    open_opts = Keyword.get(opts, :open_opts, %{})
    reuse_maps = Keyword.get(opts, :reuse_maps, %{})
    attach_spec = Keyword.get(opts, :attach, :none)
    ringbuf_map = Keyword.get(opts, :ringbuf_map)
    ringbuf_mode = Keyword.get(opts, :ringbuf_mode, :list)
    ringbuf_max_events = Keyword.get(opts, :ringbuf_max_events, @default_ringbuf_max_events)
    ringbuf_max_bytes = Keyword.get(opts, :ringbuf_max_bytes, @default_ringbuf_max_bytes)
    on_event = Keyword.get(opts, :on_event)
    enable_stats = Keyword.get(opts, :enable_stats, false)
    pin_dir = Keyword.get(opts, :pin_dir)

    with :ok <- validate_ringbuf_opts(ringbuf_mode, ringbuf_max_events, ringbuf_max_bytes),
         :ok <- validate_pin_dir(pin_dir),
         {:ok, elf_bin, _compile_us} <- compile_source(opts, compile_opts),
         {:ok, %{object: obj, programs: progs, maps: maps}} <-
           Native.object_open_mem(elf_bin, open_opts) do
      cfg = %{
        opts: opts,
        reuse_maps: reuse_maps,
        attach_spec: attach_spec,
        ringbuf_map: ringbuf_map,
        ringbuf_mode: ringbuf_mode,
        ringbuf_max_events: ringbuf_max_events,
        ringbuf_max_bytes: ringbuf_max_bytes,
        on_event: on_event,
        enable_stats: enable_stats,
        compile_opts: compile_opts,
        pin_dir: pin_dir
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

  defp init_opened_object(obj, progs, maps, %{pin_dir: nil} = cfg) do
    with :ok <- apply_map_reuse(obj, cfg.reuse_maps),
         :ok <- Native.object_load(obj),
         {:ok, prog_name} <- resolve_program_name(Keyword.get(cfg.opts, :program), progs),
         {:ok, link} <- Link.attach(obj, prog_name, cfg.attach_spec) do
      case init_ringbuf_and_stats(obj, cfg.ringbuf_map, cfg.enable_stats) do
        {:ok, rb, sel_ref, stats_guard} ->
          {:ok,
           build_state(obj, link, rb, sel_ref, stats_guard, prog_name, maps, cfg, %{
             pinned_link_path: nil,
             pinned_maps: %{},
             adopted: false
           })}

        {:error, _} = err ->
          if link, do: Link.destroy(link)
          err
      end
    end
  end

  defp init_opened_object(obj, progs, maps, %{pin_dir: pin_dir} = cfg) when is_binary(pin_dir) do
    with :ok <- File.mkdir_p(pin_dir),
         {:ok, existing_reuse, opened_pmaps, existing_pinned_maps} <-
           open_existing_pinned_maps(pin_dir, maps, cfg.reuse_maps) do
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

  defp init_adopted_pinned(
         obj,
         progs,
         maps,
         cfg,
         merged_reuse,
         link_pin_path,
         existing_pinned_maps
       ) do
    with {:ok, link} <- Link.open_pinned(link_pin_path) do
      result =
        with :ok <- apply_map_reuse(obj, merged_reuse),
             :ok <- Native.object_load(obj),
             {:ok, prog_name} <- resolve_program_name(Keyword.get(cfg.opts, :program), progs),
             :ok <- Link.update_program(link, obj, prog_name),
             {:ok, all_pinned_maps, newly_pinned_maps} <-
               pin_missing_maps(obj, maps, cfg.pin_dir, existing_pinned_maps) do
          case init_ringbuf_and_stats(obj, cfg.ringbuf_map, cfg.enable_stats) do
            {:ok, rb, sel_ref, stats_guard} ->
              {:ok,
               build_state(obj, link, rb, sel_ref, stats_guard, prog_name, maps, cfg, %{
                 pinned_link_path: link_pin_path,
                 pinned_maps: all_pinned_maps,
                 adopted: true
               })}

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
    with :ok <- apply_map_reuse(obj, merged_reuse),
         :ok <- Native.object_load(obj),
         {:ok, prog_name} <- resolve_program_name(Keyword.get(cfg.opts, :program), progs),
         {:ok, link} <- Link.attach(obj, prog_name, cfg.attach_spec) do
      pin_result =
        with {:ok, pinned_link} <- maybe_pin_link(link, link_pin_path),
             {:ok, all_pinned_maps, newly_pinned_maps} <-
               pin_missing_maps(obj, maps, cfg.pin_dir, existing_pinned_maps) do
          case init_ringbuf_and_stats(obj, cfg.ringbuf_map, cfg.enable_stats) do
            {:ok, rb, sel_ref, stats_guard} ->
              {:ok,
               build_state(obj, link, rb, sel_ref, stats_guard, prog_name, maps, cfg, %{
                 pinned_link_path: pinned_link,
                 pinned_maps: all_pinned_maps,
                 adopted: false
               })}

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

  defp build_state(obj, link, rb, sel_ref, stats_guard, prog_name, maps, cfg, pin_meta) do
    %__MODULE__{
      object: obj,
      link: link,
      ringbuf: rb,
      ringbuf_map: cfg.ringbuf_map,
      select_ref: sel_ref,
      drain_ref: nil,
      stats_guard: stats_guard,
      program_name: prog_name,
      attach_spec: cfg.attach_spec,
      maps: maps,
      on_event: cfg.on_event,
      compile_opts: cfg.compile_opts,
      pin_dir: cfg.pin_dir,
      pinned_link_path: pin_meta.pinned_link_path,
      pinned_maps: pin_meta.pinned_maps,
      adopted: pin_meta.adopted,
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
      ringbuf_mode: state.ringbuf_mode,
      ringbuf_max_events: state.ringbuf_max_events,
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
    if is_nil(state.link) do
      {:reply, {:error, :no_active_link}, state}
    else
      do_hot_swap(source, opts, state)
    end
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
    if state.link && state.pinned_link_path do
      _ = Link.unpin(state.link, state.pinned_link_path)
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

    new_state = %{state | pin_dir: nil, pinned_link_path: nil, pinned_maps: %{}}
    {:reply, :ok, new_state}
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

  def handle_info(_msg, state), do: {:noreply, state}

  @impl true
  def terminate(_reason, state) do
    if state.ringbuf, do: RingBuf.close(state.ringbuf)
    if state.link, do: Link.destroy(state.link)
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

  # ==================== Hot-Swap & Helpers ====================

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

          updated_pinned_maps =
            if is_binary(state.pin_dir) do
              case pin_missing_maps(new_obj, new_maps, state.pin_dir, state.pinned_maps) do
                {:ok, all_pinned, _newly} -> all_pinned
                {:error, _} -> state.pinned_maps
              end
            else
              state.pinned_maps
            end

          Native.object_close(state.object)

          {:ok, new_prog_info} = Telemetry.prog_info(new_obj, new_prog_name)
          {:ok, link_info} = Link.info(state.link)

          new_state = %{
            state
            | object: new_obj,
              program_name: new_prog_name,
              maps: new_maps,
              pinned_maps: updated_pinned_maps,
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

  defp link_pin_path(pin_dir), do: Path.join(pin_dir, "link")
  defp map_pin_path(pin_dir, mname), do: Path.join(pin_dir, "map_" <> mname)

  defp maybe_pin_link(nil, _path), do: {:ok, nil}

  defp maybe_pin_link(link, path) do
    case Link.pin(link, path) do
      :ok -> {:ok, path}
      {:error, _} = err -> err
    end
  end

  defp open_existing_pinned_maps(pin_dir, maps, explicit_reuse) do
    maps
    |> Enum.reject(&internal_data_map?/1)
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

  defp pin_missing_maps(obj, maps, pin_dir, existing_pinned_maps) do
    maps
    |> Enum.reject(&internal_data_map?/1)
    |> Enum.reduce_while({:ok, existing_pinned_maps, []}, fn mname, {:ok, pinned_acc, newly_acc} ->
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

  defp normalize_source(bin) when is_binary(bin), do: [elf: bin]
  defp normalize_source({:elf, bin}) when is_binary(bin), do: [elf: bin]
  defp normalize_source({:c, src}) when is_binary(src), do: [c_source: src]
  defp normalize_source({:c_source, src}) when is_binary(src), do: [c_source: src]
  defp normalize_source({:pure_spec, spec}) when is_map(spec), do: [pure_spec: spec]
  defp normalize_source(opts) when is_list(opts), do: opts

  defp compile_source(opts, compile_opts) do
    cond do
      is_binary(opts[:elf]) ->
        {:ok, opts[:elf], 0}

      is_binary(opts[:c_source]) ->
        Refract.compile_c_timed(opts[:c_source], compile_opts)

      is_binary(opts[:c]) ->
        Refract.compile_c_timed(opts[:c], compile_opts)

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
