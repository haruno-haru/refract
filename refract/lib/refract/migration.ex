defmodule Refract.Migration do
  @moduledoc """
  Transactional live hot-swap map migration planner and executor.

  Plans map transitions between old and new `Refract.Schema.MapSpec` sets,
  failing closed before touching any kernel object whenever a schema change
  cannot be migrated safely, and executes hot-swaps with:

    * Pre-load FD reuse (`bpf_map__reuse_fd`) for identical maps
    * Kernel load verification before any live mutation
    * Pre-swap entry copying with schema decoding, transformation, and encoding
      for normal and per-CPU maps
    * Atomic program replacement (`BPF_LINK_UPDATE`)
    * Optional post-swap delta reconciliation (`:merge_counters` or
      `:overwrite_missing`) to preserve updates written during the swap window
  """

  alias Refract.Link
  alias Refract.Map, as: BpfMap
  alias Refract.Native
  alias Refract.Schema
  alias Refract.Schema.MapSpec

  @type reconcile_mode :: :none | :merge_counters | :overwrite_missing

  @type transform_fn ::
          (term(), term() -> {:ok, term()} | :skip | {:error, term()})

  @type key_transform_fn ::
          (term() -> {:ok, term()} | :skip | {:error, term()})

  @type action ::
          {:reuse_fd, String.t()}
          | {:create_new, String.t()}
          | {:drop_old, String.t()}
          | {:reopen_ringbuf, String.t()}
          | {:migrate, String.t(), :identity | transform_fn()}

  defmodule Plan do
    @moduledoc """
    Validated migration plan produced by `Refract.Migration.plan/3`.
    """

    @type t :: %__MODULE__{
            actions: [Refract.Migration.action()],
            old_specs: %{optional(String.t()) => MapSpec.t()},
            new_specs: %{optional(String.t()) => MapSpec.t()},
            key_transforms: %{optional(String.t()) => Refract.Migration.key_transform_fn()},
            reconcile_modes: %{optional(String.t()) => Refract.Migration.reconcile_mode()}
          }

    defstruct actions: [],
              old_specs: %{},
              new_specs: %{},
              key_transforms: %{},
              reconcile_modes: %{}
  end

  @valid_reconcile_modes [:none, :merge_counters, :overwrite_missing]

  # ==================== Planning ====================

  @doc """
  Computes a transactional migration plan from `old_specs` to `new_specs`.

  Both `old_specs` and `new_specs` may be lists of `%Refract.Schema.MapSpec{}`
  or maps of `%{map_name => %Refract.Schema.MapSpec{}}`.

  Options:
    * `:defaults` - explicit defaults for newly added fields in additive struct
      migrations, either scoped per map (`%{"stats" => %{drops: 0}}`) or flat
      (`%{drops: 0}`)
    * `:migrate_fns` - map of `%{map_name => fn(key, old_val) -> {:ok, new_val} | :skip end}`
    * `:migrate_key_fns` (or `:migrate_key_fn`) - map of
      `%{map_name => fn(old_key) -> {:ok, new_key} | :skip end}` (or a single
      1-arity function)
    * `:reconcile_mode` - default post-swap reconciliation mode
      (`:none | :merge_counters | :overwrite_missing` or `%{map_name => mode}`)

  Fails closed with `{:error, {:map_schema_incompatible, name, diff}}` on
  map type changes, key schema changes without a key migration function,
  removed or type-changed value fields without an explicit migrate function,
  or added struct fields lacking explicit defaults.
  """
  @spec plan(
          [MapSpec.t()] | %{String.t() => MapSpec.t()},
          [MapSpec.t()] | %{String.t() => MapSpec.t()},
          keyword()
        ) ::
          {:ok, Plan.t()} | {:error, term()}
  def plan(old_specs, new_specs, opts \\ []) when is_list(opts) do
    with {:ok, old_order, old_map} <- index_specs(old_specs),
         {:ok, new_order, new_map} <- index_specs(new_specs),
         {:ok, defaults_opt} <- validate_defaults_opt(Keyword.get(opts, :defaults, %{})),
         {:ok, migrate_fns} <- validate_migrate_fns(Keyword.get(opts, :migrate_fns, %{})),
         {:ok, key_fns} <-
           validate_migrate_key_fns(
             Keyword.get(opts, :migrate_key_fns, Keyword.get(opts, :migrate_key_fn, %{}))
           ),
         {:ok, reconcile_modes} <-
           resolve_reconcile_modes(Keyword.get(opts, :reconcile_mode, :none), new_order) do
      plan_maps(
        old_order,
        old_map,
        new_order,
        new_map,
        defaults_opt,
        migrate_fns,
        key_fns,
        reconcile_modes
      )
    end
  end

  # ==================== Execution ====================

  @doc """
  Executes a validated `%Refract.Migration.Plan{}` using injectable `callbacks`.

  Callbacks map (missing entries default to real `Refract.Map`, `Refract.Link`,
  and internal NIF runtime adapters):
    * `:reuse_fd` - `fn(new_obj, map_name, old_obj) -> :ok | {:error, term()}`
    * `:load_new_obj` - `fn(new_obj) -> :ok | {:error, term()}`
    * `:dump_entries` - `fn(obj, map_name) -> {:ok, [{key_bin, val_bin_or_percpu_list}]} | {:error, term()}`
    * `:put_entry` - `fn(obj, map_name, key_bin, val_bin_or_percpu_list) -> :ok | {:error, term()}`
    * `:lookup_entry` - optional `fn(obj, map_name, key_bin) -> {:ok, val_bin_or_percpu_list} | :not_found | {:error, term()}`
    * `:swap_links` - `fn(new_obj) -> :ok | {:error, term()}`
    * `:reopen_ringbuf` - optional `fn(new_obj, map_name) -> :ok | {:error, term()}`

  Options:
    * `:old_obj` - source eBPF object handle (also accepted in `callbacks[:old_obj]`)
    * `:new_obj` - candidate eBPF object handle (also accepted in `callbacks[:new_obj]`)
    * `:link` / `:program_name` - used to build a default `:swap_links` callback
    * `:reconcile_mode` - `:none | :merge_counters | :overwrite_missing` or
      `%{map_name => mode}` overriding plan defaults
    * `:counter_fields` - optional list of struct field atoms (or
      `%{map_name => [atom()]}`) restricting which numeric fields accumulate
      deltas under `:merge_counters`
    * `:batch_size` - batch size for default `Refract.Map.lookup_batch/4` adapter
      (default `64`)
  """
  @spec execute(Plan.t(), map(), keyword()) :: {:ok, map()} | {:error, term()}
  def execute(plan, callbacks \\ %{}, opts \\ [])

  def execute(%Plan{} = plan, callbacks, opts) when is_map(callbacks) and is_list(opts) do
    old_obj = Keyword.get(opts, :old_obj, Map.get(callbacks, :old_obj))
    new_obj = Keyword.get(opts, :new_obj, Map.get(callbacks, :new_obj))
    migrated_names = for {:migrate, name, _tf} <- plan.actions, do: name

    with {:ok, reconcile_modes} <-
           resolve_execute_reconcile_modes(
             plan,
             Keyword.get(opts, :reconcile_mode),
             migrated_names
           ),
         {:ok, counter_fields_map} <-
           normalize_counter_fields(Keyword.get(opts, :counter_fields), migrated_names),
         {:ok, cbs} <- build_callbacks(plan, callbacks, opts),
         {:ok, reused} <- run_preload_reuse(plan.actions, new_obj, old_obj, cbs.reuse_fd),
         :ok <- run_load_new_obj(new_obj, cbs.load_new_obj),
         {:ok, copy_records} <-
           run_initial_copy(plan, old_obj, new_obj, cbs.dump_entries, cbs.put_entry),
         :ok <- run_swap_links(new_obj, cbs.swap_links),
         {:ok, reopened_ringbufs} <-
           run_reopen_ringbufs(plan.actions, new_obj, cbs.reopen_ringbuf),
         {:ok, migrated_summary} <-
           run_post_swap_reconcile(
             plan,
             copy_records,
             old_obj,
             new_obj,
             reconcile_modes,
             counter_fields_map,
             cbs
           ) do
      created = for {:create_new, name} <- plan.actions, do: name
      dropped = for {:drop_old, name} <- plan.actions, do: name

      {:ok,
       %{
         reused: reused,
         migrated: migrated_summary,
         created: created,
         dropped: dropped,
         reopened_ringbufs: reopened_ringbufs
       }}
    end
  end

  def execute(other, _callbacks, _opts), do: {:error, {:invalid_plan, other}}

  # ==================== Planning Internals ====================

  defp index_specs(specs) when is_list(specs) do
    Enum.reduce_while(specs, {:ok, [], %{}}, fn
      %MapSpec{name: name} = spec, {:ok, order, acc} ->
        if Map.has_key?(acc, name) do
          {:halt, {:error, {:duplicate_map_name, name}}}
        else
          {:cont, {:ok, [name | order], Map.put(acc, name, spec)}}
        end

      bad, _acc ->
        {:halt, {:error, {:invalid_map_spec, bad}}}
    end)
    |> case do
      {:ok, order, acc} -> {:ok, Enum.reverse(order), acc}
      {:error, _} = err -> err
    end
  end

  defp index_specs(specs) when is_map(specs) do
    specs
    |> Enum.sort_by(fn {k, _v} -> to_string(k) end)
    |> Enum.reduce_while({:ok, [], %{}}, fn
      {_k, %MapSpec{name: name} = spec}, {:ok, order, acc} ->
        if Map.has_key?(acc, name) do
          {:halt, {:error, {:duplicate_map_name, name}}}
        else
          {:cont, {:ok, [name | order], Map.put(acc, name, spec)}}
        end

      {_k, bad}, _acc ->
        {:halt, {:error, {:invalid_map_spec, bad}}}
    end)
    |> case do
      {:ok, order, acc} -> {:ok, Enum.reverse(order), acc}
      {:error, _} = err -> err
    end
  end

  defp index_specs(other), do: {:error, {:invalid_map_specs, other}}

  defp validate_defaults_opt(map) when is_map(map), do: {:ok, map}
  defp validate_defaults_opt(other), do: {:error, {:invalid_defaults_option, other}}

  defp validate_migrate_fns(map) when is_map(map) do
    Enum.reduce_while(map, {:ok, %{}}, fn {name, fun}, {:ok, acc} ->
      if is_function(fun, 2) do
        {:cont, {:ok, Map.put(acc, to_map_key(name), fun)}}
      else
        {:halt, {:error, {:invalid_migrate_fn, name, fun}}}
      end
    end)
  end

  defp validate_migrate_fns(other), do: {:error, {:invalid_migrate_fns, other}}

  defp validate_migrate_key_fns(fun) when is_function(fun, 1) do
    {:ok, {:global, fun}}
  end

  defp validate_migrate_key_fns(map) when is_map(map) do
    Enum.reduce_while(map, {:ok, %{}}, fn {name, fun}, {:ok, acc} ->
      if is_function(fun, 1) do
        {:cont, {:ok, Map.put(acc, to_map_key(name), fun)}}
      else
        {:halt, {:error, {:invalid_migrate_key_fn, name, fun}}}
      end
    end)
  end

  defp validate_migrate_key_fns(other), do: {:error, {:invalid_migrate_key_fns, other}}

  defp to_map_key(name) when is_atom(name), do: Atom.to_string(name)
  defp to_map_key(name) when is_binary(name), do: name
  defp to_map_key(other), do: other

  defp resolve_reconcile_modes(mode, names) when mode in @valid_reconcile_modes do
    {:ok, Map.new(names, fn n -> {n, mode} end)}
  end

  defp resolve_reconcile_modes(modes, _names) when is_map(modes) do
    Enum.reduce_while(modes, {:ok, %{}}, fn {name, mode}, {:ok, acc} ->
      if mode in @valid_reconcile_modes do
        {:cont, {:ok, Map.put(acc, to_map_key(name), mode)}}
      else
        {:halt, {:error, {:invalid_reconcile_mode, mode}}}
      end
    end)
  end

  defp resolve_reconcile_modes(bad, _names), do: {:error, {:invalid_reconcile_mode, bad}}

  defp plan_maps(
         old_order,
         old_map,
         new_order,
         new_map,
         defaults_opt,
         migrate_fns,
         key_fns,
         reconcile_modes
       ) do
    new_result =
      Enum.reduce_while(new_order, {:ok, [], %{}}, fn name, {:ok, actions, key_transforms} ->
        new_spec = Map.fetch!(new_map, name)

        case Map.fetch(old_map, name) do
          :error ->
            {:cont, {:ok, [{:create_new, name} | actions], key_transforms}}

          {:ok, old_spec} ->
            case classify_pair(name, old_spec, new_spec, defaults_opt, migrate_fns, key_fns) do
              {:ok, action, nil} ->
                {:cont, {:ok, [action | actions], key_transforms}}

              {:ok, action, key_fn} ->
                {:cont, {:ok, [action | actions], Map.put(key_transforms, name, key_fn)}}

              {:error, _} = err ->
                {:halt, err}
            end
        end
      end)

    with {:ok, rev_actions, key_transforms} <- new_result do
      dropped_actions =
        old_order
        |> Enum.reject(&Map.has_key?(new_map, &1))
        |> Enum.map(&{:drop_old, &1})

      {:ok,
       %Plan{
         actions: Enum.reverse(rev_actions) ++ dropped_actions,
         old_specs: old_map,
         new_specs: new_map,
         key_transforms: key_transforms,
         reconcile_modes: reconcile_modes
       }}
    end
  end

  defp classify_pair(name, old_spec, new_spec, defaults_opt, migrate_fns, key_fns) do
    diff = Schema.diff(old_spec, new_spec)

    cond do
      diff == :identical and Schema.compatible_for_reuse?(old_spec, new_spec) ->
        {:ok, {:reuse_fd, name}, nil}

      old_spec.type != new_spec.type ->
        {:error, {:map_schema_incompatible, name, diff}}

      old_spec.type == :ringbuf ->
        if old_spec.flags == new_spec.flags do
          {:ok, {:reopen_ringbuf, name}, nil}
        else
          {:error, {:map_schema_incompatible, name, diff}}
        end

      true ->
        classify_same_type_migration(
          name,
          old_spec,
          new_spec,
          diff,
          defaults_opt,
          migrate_fns,
          key_fns
        )
    end
  end

  defp classify_same_type_migration(
         name,
         old_spec,
         new_spec,
         {:changed, changes} = diff,
         defaults_opt,
         migrate_fns,
         key_fns
       ) do
    key_changed? = old_spec.key.fingerprint != new_spec.key.fingerprint
    value_changed? = old_spec.value.fingerprint != new_spec.value.fingerprint
    flags_changed? = old_spec.flags != new_spec.flags

    key_fn = fetch_key_fn(key_fns, name)
    custom_val_fn = Map.get(migrate_fns, name)

    cond do
      key_changed? and is_nil(key_fn) ->
        {:error, {:map_schema_incompatible, name, diff}}

      flags_changed? and is_nil(custom_val_fn) ->
        {:error, {:map_schema_incompatible, name, diff}}

      not value_changed? and not key_changed? and not flags_changed? ->
        # Only max_entries changed
        transform = custom_val_fn || :identity
        {:ok, {:migrate, name, transform}, nil}

      not value_changed? ->
        transform = custom_val_fn || :identity
        {:ok, {:migrate, name, transform}, if(key_changed?, do: key_fn, else: nil)}

      is_function(custom_val_fn, 2) ->
        {:ok, {:migrate, name, custom_val_fn}, if(key_changed?, do: key_fn, else: nil)}

      true ->
        case build_additive_struct_transform(
               name,
               old_spec,
               new_spec,
               changes,
               defaults_opt,
               diff
             ) do
          {:ok, auto_fn} ->
            {:ok, {:migrate, name, auto_fn}, if(key_changed?, do: key_fn, else: nil)}

          {:error, _} = err ->
            err
        end
    end
  end

  defp fetch_key_fn({:global, fun}, _name), do: fun
  defp fetch_key_fn(map, name) when is_map(map), do: Map.get(map, name)

  defp build_additive_struct_transform(
         name,
         %MapSpec{value: %Schema{kind: :struct}},
         %MapSpec{value: %Schema{kind: :struct} = new_val_schema},
         %{value: %{kind: :struct} = val_diff},
         defaults_opt,
         diff
       ) do
    if val_diff.removed_fields == [] and val_diff.changed_fields == [] do
      map_defaults = extract_map_defaults(defaults_opt, name)

      val_diff.added_fields
      |> Enum.reduce_while({:ok, %{}}, fn field, {:ok, acc} ->
        case Map.fetch(map_defaults, field.name) do
          :error ->
            {:halt, {:error, {:map_schema_incompatible, name, diff}}}

          {:ok, default_val} ->
            child_schema = Map.fetch!(new_val_schema.children, field.name)

            case Schema.encode(child_schema, default_val) do
              {:ok, _bin} ->
                {:cont, {:ok, Map.put(acc, field.name, default_val)}}

              {:error, reason} ->
                {:halt, {:error, {:invalid_migration_default, name, field.name, reason}}}
            end
        end
      end)
      |> case do
        {:ok, added_defaults} ->
          transform_fn = fn _key, old_val when is_map(old_val) ->
            {:ok, Map.merge(old_val, added_defaults)}
          end

          {:ok, transform_fn}

        {:error, _} = err ->
          err
      end
    else
      {:error, {:map_schema_incompatible, name, diff}}
    end
  end

  defp build_additive_struct_transform(name, _old_spec, _new_spec, _changes, _defaults_opt, diff) do
    {:error, {:map_schema_incompatible, name, diff}}
  end

  defp extract_map_defaults(defaults_opt, map_name) do
    case Map.fetch(defaults_opt, map_name) do
      {:ok, scoped} when is_map(scoped) ->
        scoped

      _ ->
        defaults_opt
        |> Enum.filter(fn {k, _v} -> is_atom(k) end)
        |> Map.new()
    end
  end

  # ==================== Execution Internals ====================

  defp resolve_execute_reconcile_modes(plan, nil, migrated_names) do
    modes =
      Map.new(migrated_names, fn name ->
        {name, Map.get(plan.reconcile_modes, name, :none)}
      end)

    {:ok, modes}
  end

  defp resolve_execute_reconcile_modes(plan, override, migrated_names) do
    with {:ok, parsed} <- resolve_reconcile_modes(override, migrated_names) do
      modes =
        Map.new(migrated_names, fn name ->
          {name, Map.get(parsed, name, Map.get(plan.reconcile_modes, name, :none))}
        end)

      {:ok, modes}
    end
  end

  defp normalize_counter_fields(nil, _names), do: {:ok, %{}}

  defp normalize_counter_fields(fields, names) when is_list(fields) do
    if Enum.all?(fields, &is_atom/1) do
      set = MapSet.new(fields)
      {:ok, Map.new(names, fn n -> {n, set} end)}
    else
      {:error, {:invalid_counter_fields, fields}}
    end
  end

  defp normalize_counter_fields(map, _names) when is_map(map) do
    Enum.reduce_while(map, {:ok, %{}}, fn {name, fields}, {:ok, acc} ->
      if is_list(fields) and Enum.all?(fields, &is_atom/1) do
        {:cont, {:ok, Map.put(acc, to_map_key(name), MapSet.new(fields))}}
      else
        {:halt, {:error, {:invalid_counter_fields, {name, fields}}}}
      end
    end)
  end

  defp normalize_counter_fields(other, _names), do: {:error, {:invalid_counter_fields, other}}

  defp build_callbacks(plan, callbacks, opts) do
    batch_size = Keyword.get(opts, :batch_size, 64)

    with {:ok, swap_links} <- resolve_swap_links_cb(callbacks, opts) do
      reuse_fd =
        Map.get(callbacks, :reuse_fd, fn new_obj, name, old_obj ->
          BpfMap.reuse_fd(new_obj, name, {old_obj, name})
        end)

      load_new_obj =
        Map.get(callbacks, :load_new_obj, fn new_obj ->
          Native.object_load(new_obj)
        end)

      custom_dump? = Map.has_key?(callbacks, :dump_entries)

      dump_entries =
        Map.get(callbacks, :dump_entries, fn obj, name ->
          default_dump_entries(plan, obj, name, batch_size)
        end)

      put_entry =
        Map.get(callbacks, :put_entry, fn obj, name, k_bin, v_raw ->
          default_put_entry(obj, name, k_bin, v_raw)
        end)

      lookup_entry =
        case Map.fetch(callbacks, :lookup_entry) do
          {:ok, fun} ->
            fun

          :error ->
            if custom_dump? do
              nil
            else
              fn obj, name, k_bin -> default_lookup_entry(plan, obj, name, k_bin) end
            end
        end

      reopen_ringbuf = Map.get(callbacks, :reopen_ringbuf)

      {:ok,
       %{
         reuse_fd: reuse_fd,
         load_new_obj: load_new_obj,
         dump_entries: dump_entries,
         put_entry: put_entry,
         lookup_entry: lookup_entry,
         swap_links: swap_links,
         reopen_ringbuf: reopen_ringbuf
       }}
    end
  end

  defp resolve_swap_links_cb(%{swap_links: fun}, _opts) when is_function(fun, 1), do: {:ok, fun}

  defp resolve_swap_links_cb(_callbacks, opts) do
    link = Keyword.get(opts, :link)
    prog_name = Keyword.get(opts, :program_name)

    if link != nil and is_binary(prog_name) do
      {:ok, fn new_obj -> Link.update_program(link, new_obj, prog_name) end}
    else
      {:error, :missing_swap_links_callback}
    end
  end

  defp default_dump_entries(plan, obj, name, batch_size) do
    spec = Map.get(plan.old_specs, name) || Map.fetch!(plan.new_specs, name)

    cond do
      spec.type == :percpu_array ->
        dump_percpu_array(obj, name, spec.max_entries)

      Schema.percpu_map_type?(spec.type) ->
        dump_percpu_hash(obj, name, batch_size, spec.max_entries)

      spec.type == :array ->
        case BpfMap.lookup_batch(obj, name, batch_size, spec.max_entries) do
          {:ok, entries} -> {:ok, entries}
          {:error, _} -> dump_plain_array(obj, name, spec.max_entries)
        end

      true ->
        BpfMap.lookup_batch(obj, name, batch_size, spec.max_entries)
    end
  end

  defp dump_plain_array(obj, name, max_entries) do
    0..(max_entries - 1)
    |> Enum.reduce_while({:ok, []}, fn idx, {:ok, acc} ->
      k_bin = <<idx::little-unsigned-32>>

      case BpfMap.lookup(obj, name, k_bin) do
        {:ok, v_bin} -> {:cont, {:ok, [{k_bin, v_bin} | acc]}}
        :not_found -> {:cont, {:ok, acc}}
        {:error, _} = err -> {:halt, err}
      end
    end)
    |> case do
      {:ok, rev} -> {:ok, Enum.reverse(rev)}
      {:error, _} = err -> err
    end
  end

  defp dump_percpu_array(obj, name, max_entries) do
    0..(max_entries - 1)
    |> Enum.reduce_while({:ok, []}, fn idx, {:ok, acc} ->
      k_bin = <<idx::little-unsigned-32>>

      case BpfMap.lookup_percpu(obj, name, k_bin) do
        {:ok, cpu_bins} -> {:cont, {:ok, [{k_bin, cpu_bins} | acc]}}
        :not_found -> {:cont, {:ok, acc}}
        {:error, _} = err -> {:halt, err}
      end
    end)
    |> case do
      {:ok, rev} -> {:ok, Enum.reverse(rev)}
      {:error, _} = err -> err
    end
  end

  defp dump_percpu_hash(obj, name, batch_size, max_entries) do
    with {:ok, batch} <- BpfMap.lookup_batch(obj, name, batch_size, max_entries) do
      Enum.reduce_while(batch, {:ok, []}, fn {k_bin, _raw}, {:ok, acc} ->
        case BpfMap.lookup_percpu(obj, name, k_bin) do
          {:ok, cpu_bins} -> {:cont, {:ok, [{k_bin, cpu_bins} | acc]}}
          :not_found -> {:cont, {:ok, acc}}
          {:error, _} = err -> {:halt, err}
        end
      end)
      |> case do
        {:ok, rev} -> {:ok, Enum.reverse(rev)}
        {:error, _} = err -> err
      end
    end
  end

  defp default_put_entry(obj, name, k_bin, v_list) when is_list(v_list) do
    BpfMap.update_percpu(obj, name, k_bin, v_list, :any)
  end

  defp default_put_entry(obj, name, k_bin, v_bin) when is_binary(v_bin) do
    BpfMap.update(obj, name, k_bin, v_bin, :any)
  end

  defp default_lookup_entry(plan, obj, name, k_bin) do
    spec = Map.get(plan.new_specs, name) || Map.fetch!(plan.old_specs, name)

    if Schema.percpu_map_type?(spec.type) do
      BpfMap.lookup_percpu(obj, name, k_bin)
    else
      BpfMap.lookup(obj, name, k_bin)
    end
  end

  defp run_preload_reuse(actions, new_obj, old_obj, reuse_fd_cb) do
    actions
    |> Enum.reduce_while({:ok, []}, fn
      {:reuse_fd, name}, {:ok, acc} ->
        case normalize_ok(reuse_fd_cb.(new_obj, name, old_obj)) do
          :ok -> {:cont, {:ok, [name | acc]}}
          {:error, reason} -> {:halt, {:error, {:reuse_fd_failed, name, reason}}}
        end

      _other, acc ->
        {:cont, acc}
    end)
    |> case do
      {:ok, rev} -> {:ok, Enum.reverse(rev)}
      {:error, _} = err -> err
    end
  end

  defp run_load_new_obj(new_obj, load_cb) do
    case normalize_ok(load_cb.(new_obj)) do
      :ok -> :ok
      {:error, reason} -> {:error, {:load_failed, reason}}
    end
  end

  defp run_swap_links(new_obj, swap_cb) do
    case normalize_ok(swap_cb.(new_obj)) do
      :ok -> :ok
      {:error, reason} -> {:error, {:swap_links_failed, reason}}
    end
  end

  defp run_reopen_ringbufs(actions, new_obj, reopen_cb) do
    actions
    |> Enum.reduce_while({:ok, []}, fn
      {:reopen_ringbuf, name}, {:ok, acc} ->
        if is_function(reopen_cb, 2) do
          case normalize_ok(reopen_cb.(new_obj, name)) do
            :ok -> {:cont, {:ok, [name | acc]}}
            {:error, reason} -> {:halt, {:error, {:reopen_ringbuf_failed, name, reason}}}
          end
        else
          {:cont, {:ok, [name | acc]}}
        end

      _other, acc ->
        {:cont, acc}
    end)
    |> case do
      {:ok, rev} -> {:ok, Enum.reverse(rev)}
      {:error, _} = err -> err
    end
  end

  # ==================== Pre-Swap Initial Copy ====================

  defp run_initial_copy(plan, old_obj, new_obj, dump_cb, put_cb) do
    plan.actions
    |> Enum.reduce_while({:ok, []}, fn
      {:migrate, name, transform_fn}, {:ok, records} ->
        old_spec = Map.fetch!(plan.old_specs, name)
        new_spec = Map.fetch!(plan.new_specs, name)
        key_fn = Map.get(plan.key_transforms, name)

        case copy_single_map(
               name,
               old_spec,
               new_spec,
               key_fn,
               transform_fn,
               old_obj,
               new_obj,
               dump_cb,
               put_cb
             ) do
          {:ok, record} -> {:cont, {:ok, [record | records]}}
          {:error, reason} -> {:halt, {:error, {:migrate_copy_failed, name, reason}}}
        end

      _other, acc ->
        {:cont, acc}
    end)
    |> case do
      {:ok, rev} -> {:ok, Enum.reverse(rev)}
      {:error, _} = err -> err
    end
  end

  defp copy_single_map(
         name,
         old_spec,
         new_spec,
         key_fn,
         transform_fn,
         old_obj,
         new_obj,
         dump_cb,
         put_cb
       ) do
    percpu? = Schema.percpu_map_type?(old_spec.type)

    with {:ok, entries} <- dump_cb.(old_obj, name) do
      init = %{
        name: name,
        transform_fn: transform_fn,
        key_fn: key_fn,
        copied: 0,
        skipped: 0,
        pre_raw_by_old_key: %{},
        pre_decoded_by_old_key: %{}
      }

      Enum.reduce_while(entries, {:ok, init}, fn {old_k_bin, old_v_raw}, {:ok, acc} ->
        acc = %{acc | pre_raw_by_old_key: Map.put(acc.pre_raw_by_old_key, old_k_bin, old_v_raw)}

        case transform_entry(
               old_spec,
               new_spec,
               key_fn,
               transform_fn,
               old_k_bin,
               old_v_raw,
               percpu?
             ) do
          :skip ->
            {:cont, {:ok, %{acc | skipped: acc.skipped + 1}}}

          {:ok, new_k_bin, new_v_raw, new_v_decoded} ->
            case normalize_ok(put_cb.(new_obj, name, new_k_bin, new_v_raw)) do
              :ok ->
                pre_decoded =
                  Map.put(acc.pre_decoded_by_old_key, old_k_bin, {new_k_bin, new_v_decoded})

                {:cont,
                 {:ok, %{acc | copied: acc.copied + 1, pre_decoded_by_old_key: pre_decoded}}}

              {:error, reason} ->
                {:halt, {:error, {:put_entry_failed, reason}}}
            end

          {:error, _} = err ->
            {:halt, err}
        end
      end)
    end
  end

  defp transform_entry(old_spec, _new_spec, nil, :identity, old_k_bin, old_v_raw, percpu?) do
    with :ok <- validate_raw_key(old_spec.key, old_k_bin),
         :ok <- validate_raw_val(old_spec.value, old_v_raw, percpu?) do
      # Defer decoding for :identity until post-swap reconciliation actually detects a delta
      {:ok, old_k_bin, old_v_raw, :lazy_identity}
    end
  end

  defp transform_entry(old_spec, new_spec, key_fn, transform_fn, old_k_bin, old_v_raw, percpu?) do
    with {:ok, old_key} <- Schema.decode(old_spec.key, old_k_bin),
         {:ok, _new_key, new_k_bin} <-
           apply_key_transform(old_key, old_k_bin, key_fn, new_spec.key) do
      if percpu? do
        transform_percpu_value(
          old_spec.value,
          new_spec.value,
          transform_fn,
          old_key,
          new_k_bin,
          old_v_raw
        )
      else
        transform_scalar_value(
          old_spec.value,
          new_spec.value,
          transform_fn,
          old_key,
          new_k_bin,
          old_v_raw
        )
      end
    end
  end

  defp apply_key_transform(old_key, old_k_bin, nil, _new_key_schema) do
    {:ok, old_key, old_k_bin}
  end

  defp apply_key_transform(old_key, _old_k_bin, key_fn, new_key_schema) do
    case key_fn.(old_key) do
      :skip ->
        :skip

      {:ok, new_key} ->
        with {:ok, new_k_bin} <- Schema.encode(new_key_schema, new_key) do
          {:ok, new_key, new_k_bin}
        end

      {:error, _} = err ->
        err

      other ->
        {:error, {:invalid_key_transform_return, other}}
    end
  end

  defp transform_scalar_value(
         old_val_schema,
         _new_val_schema,
         :identity,
         _old_key,
         new_k_bin,
         old_v_bin
       ) do
    with :ok <- validate_raw_val(old_val_schema, old_v_bin, false) do
      {:ok, new_k_bin, old_v_bin, :lazy_identity}
    end
  end

  defp transform_scalar_value(
         old_val_schema,
         new_val_schema,
         transform_fn,
         old_key,
         new_k_bin,
         old_v_bin
       ) do
    with {:ok, old_val} <- Schema.decode(old_val_schema, old_v_bin) do
      case transform_fn.(old_key, old_val) do
        :skip ->
          :skip

        {:ok, new_val} ->
          with {:ok, new_v_bin} <- Schema.encode(new_val_schema, new_val) do
            {:ok, new_k_bin, new_v_bin, new_val}
          end

        {:error, _} = err ->
          err

        other ->
          {:error, {:invalid_migrate_fn_return, other}}
      end
    end
  end

  defp transform_percpu_value(
         old_val_schema,
         _new_val_schema,
         :identity,
         _old_key,
         new_k_bin,
         cpu_bins
       ) do
    with :ok <- validate_raw_val(old_val_schema, cpu_bins, true) do
      {:ok, new_k_bin, cpu_bins, :lazy_identity}
    end
  end

  defp transform_percpu_value(
         old_val_schema,
         new_val_schema,
         transform_fn,
         old_key,
         new_k_bin,
         cpu_bins
       )
       when is_list(cpu_bins) and cpu_bins != [] do
    zero_bin = :binary.copy(<<0>>, new_val_schema.byte_size)

    cpu_bins
    |> Enum.reduce_while({:ok, [], [], false}, fn cpu_bin, {:ok, bins_acc, vals_acc, any_kept} ->
      with {:ok, old_val} <- Schema.decode(old_val_schema, cpu_bin) do
        case transform_fn.(old_key, old_val) do
          :skip ->
            case Schema.decode(new_val_schema, zero_bin) do
              {:ok, zero_decoded} ->
                {:cont, {:ok, [zero_bin | bins_acc], [zero_decoded | vals_acc], any_kept}}

              {:error, _} ->
                {:cont, {:ok, [zero_bin | bins_acc], [:skipped_slot | vals_acc], any_kept}}
            end

          {:ok, new_val} ->
            case Schema.encode(new_val_schema, new_val) do
              {:ok, new_bin} ->
                {:cont, {:ok, [new_bin | bins_acc], [new_val | vals_acc], true}}

              {:error, _} = err ->
                {:halt, err}
            end

          {:error, _} = err ->
            {:halt, err}

          other ->
            {:halt, {:error, {:invalid_migrate_fn_return, other}}}
        end
      else
        {:error, _} = err -> {:halt, err}
      end
    end)
    |> case do
      {:ok, _bins, _vals, false} ->
        :skip

      {:ok, rev_bins, rev_vals, true} ->
        {:ok, new_k_bin, Enum.reverse(rev_bins), Enum.reverse(rev_vals)}

      {:error, _} = err ->
        err
    end
  end

  defp transform_percpu_value(_old_s, _new_s, _tf, _key, _new_k, other) do
    {:error, {:invalid_percpu_value, other}}
  end

  defp validate_raw_key(key_schema, k_bin) when is_binary(k_bin) do
    if byte_size(k_bin) == key_schema.byte_size do
      :ok
    else
      {:error, {:invalid_key_size, %{expected: key_schema.byte_size, actual: byte_size(k_bin)}}}
    end
  end

  defp validate_raw_key(_key_schema, other), do: {:error, {:invalid_key_binary, other}}

  defp validate_raw_val(val_schema, cpu_bins, true) when is_list(cpu_bins) and cpu_bins != [] do
    Enum.reduce_while(cpu_bins, :ok, fn bin, :ok ->
      case validate_raw_val(val_schema, bin, false) do
        :ok -> {:cont, :ok}
        {:error, _} = err -> {:halt, err}
      end
    end)
  end

  defp validate_raw_val(_val_schema, other, true), do: {:error, {:invalid_percpu_value, other}}

  defp validate_raw_val(val_schema, v_bin, false) when is_binary(v_bin) do
    if byte_size(v_bin) == val_schema.byte_size do
      :ok
    else
      {:error, {:invalid_value_size, %{expected: val_schema.byte_size, actual: byte_size(v_bin)}}}
    end
  end

  defp validate_raw_val(_val_schema, other, false), do: {:error, {:invalid_value_binary, other}}

  # ==================== Post-Swap Delta Reconciliation ====================

  defp run_post_swap_reconcile(
         plan,
         copy_records,
         old_obj,
         new_obj,
         reconcile_modes,
         counter_fields_map,
         cbs
       ) do
    copy_records
    |> Enum.reduce_while({:ok, []}, fn rec, {:ok, acc} ->
      mode = Map.get(reconcile_modes, rec.name, :none)
      counter_fields = Map.get(counter_fields_map, rec.name)

      case reconcile_single_map(plan, rec, mode, counter_fields, old_obj, new_obj, cbs) do
        {:ok, delta_merged} ->
          entry = %{
            name: rec.name,
            copied: rec.copied,
            skipped: rec.skipped,
            delta_merged: delta_merged
          }

          {:cont, {:ok, [entry | acc]}}

        {:error, reason} ->
          {:halt, {:error, {:reconcile_failed, rec.name, reason}}}
      end
    end)
    |> case do
      {:ok, rev} -> {:ok, Enum.reverse(rev)}
      {:error, _} = err -> err
    end
  end

  defp reconcile_single_map(_plan, _rec, :none, _counter_fields, _old_obj, _new_obj, _cbs) do
    {:ok, 0}
  end

  defp reconcile_single_map(plan, rec, :merge_counters, counter_fields, old_obj, new_obj, cbs) do
    old_spec = Map.fetch!(plan.old_specs, rec.name)
    new_spec = Map.fetch!(plan.new_specs, rec.name)
    percpu? = Schema.percpu_map_type?(old_spec.type)

    with {:ok, post_entries} <- cbs.dump_entries.(old_obj, rec.name),
         {:ok, lookup_fn} <- prepare_new_lookup(rec.name, new_obj, cbs) do
      Enum.reduce_while(post_entries, {:ok, 0}, fn {old_k_bin, old_post_raw}, {:ok, merged_cnt} ->
        case Map.fetch(rec.pre_raw_by_old_key, old_k_bin) do
          {:ok, ^old_post_raw} ->
            # Identical bytes before and after swap: zero updates occurred in swap window
            {:cont, {:ok, merged_cnt}}

          {:ok, old_pre_raw} ->
            reconcile_existing_counter(
              rec,
              old_spec,
              new_spec,
              old_k_bin,
              old_pre_raw,
              old_post_raw,
              percpu?,
              counter_fields,
              new_obj,
              lookup_fn,
              cbs.put_entry,
              merged_cnt
            )

          :error ->
            reconcile_new_window_counter(
              rec,
              old_spec,
              new_spec,
              old_k_bin,
              old_post_raw,
              percpu?,
              counter_fields,
              new_obj,
              lookup_fn,
              cbs.put_entry,
              merged_cnt
            )
        end
      end)
    end
  end

  defp reconcile_single_map(plan, rec, :overwrite_missing, _counter_fields, old_obj, new_obj, cbs) do
    old_spec = Map.fetch!(plan.old_specs, rec.name)
    new_spec = Map.fetch!(plan.new_specs, rec.name)
    percpu? = Schema.percpu_map_type?(old_spec.type)

    with {:ok, post_entries} <- cbs.dump_entries.(old_obj, rec.name),
         {:ok, lookup_fn} <- prepare_new_lookup(rec.name, new_obj, cbs) do
      Enum.reduce_while(post_entries, {:ok, 0}, fn {old_k_bin, old_post_raw}, {:ok, merged_cnt} ->
        if Map.has_key?(rec.pre_raw_by_old_key, old_k_bin) do
          {:cont, {:ok, merged_cnt}}
        else
          case transform_entry(
                 old_spec,
                 new_spec,
                 rec.key_fn,
                 rec.transform_fn,
                 old_k_bin,
                 old_post_raw,
                 percpu?
               ) do
            :skip ->
              {:cont, {:ok, merged_cnt}}

            {:ok, new_k_bin, new_v_raw, _decoded} ->
              case lookup_fn.(new_k_bin) do
                :not_found ->
                  case normalize_ok(cbs.put_entry.(new_obj, rec.name, new_k_bin, new_v_raw)) do
                    :ok -> {:cont, {:ok, merged_cnt + 1}}
                    {:error, reason} -> {:halt, {:error, {:put_entry_failed, reason}}}
                  end

                {:ok, _existing} ->
                  {:cont, {:ok, merged_cnt}}

                {:error, _} = err ->
                  {:halt, err}
              end

            {:error, _} = err ->
              {:halt, err}
          end
        end
      end)
    end
  end

  defp reconcile_existing_counter(
         rec,
         old_spec,
         new_spec,
         old_k_bin,
         old_pre_raw,
         old_post_raw,
         percpu?,
         counter_fields,
         new_obj,
         lookup_fn,
         put_cb,
         merged_cnt
       ) do
    case transform_entry(
           old_spec,
           new_spec,
           rec.key_fn,
           rec.transform_fn,
           old_k_bin,
           old_post_raw,
           percpu?
         ) do
      :skip ->
        {:cont, {:ok, merged_cnt}}

      {:ok, new_k_bin, new_post_raw, new_post_maybe_lazy} ->
        with {:ok, new_post_val} <-
               materialize_decoded(new_spec.value, new_post_raw, new_post_maybe_lazy, percpu?),
             {:ok, maybe_pre_val} <-
               resolve_pre_decoded(rec, old_k_bin, old_pre_raw, new_spec.value, percpu?) do
          merge_and_write_counter(
            rec.name,
            new_spec.value,
            new_k_bin,
            new_post_raw,
            maybe_pre_val,
            new_post_val,
            percpu?,
            counter_fields,
            new_obj,
            lookup_fn,
            put_cb,
            merged_cnt
          )
        else
          {:error, _} = err -> {:halt, err}
        end

      {:error, _} = err ->
        {:halt, err}
    end
  end

  defp reconcile_new_window_counter(
         rec,
         old_spec,
         new_spec,
         old_k_bin,
         old_post_raw,
         percpu?,
         counter_fields,
         new_obj,
         lookup_fn,
         put_cb,
         merged_cnt
       ) do
    case transform_entry(
           old_spec,
           new_spec,
           rec.key_fn,
           rec.transform_fn,
           old_k_bin,
           old_post_raw,
           percpu?
         ) do
      :skip ->
        {:cont, {:ok, merged_cnt}}

      {:ok, new_k_bin, new_post_raw, new_post_maybe_lazy} ->
        with {:ok, new_post_val} <-
               materialize_decoded(new_spec.value, new_post_raw, new_post_maybe_lazy, percpu?) do
          merge_and_write_counter(
            rec.name,
            new_spec.value,
            new_k_bin,
            new_post_raw,
            :from_zero,
            new_post_val,
            percpu?,
            counter_fields,
            new_obj,
            lookup_fn,
            put_cb,
            merged_cnt
          )
        else
          {:error, _} = err -> {:halt, err}
        end

      {:error, _} = err ->
        {:halt, err}
    end
  end

  defp merge_and_write_counter(
         map_name,
         val_schema,
         new_k_bin,
         new_post_raw,
         pre_state,
         new_post_val,
         percpu?,
         counter_fields,
         new_obj,
         lookup_fn,
         put_cb,
         merged_cnt
       ) do
    case lookup_fn.(new_k_bin) do
      :not_found ->
        case pre_state do
          :from_zero ->
            case normalize_ok(put_cb.(new_obj, map_name, new_k_bin, new_post_raw)) do
              :ok -> {:cont, {:ok, merged_cnt + 1}}
              {:error, reason} -> {:halt, {:error, {:put_entry_failed, reason}}}
            end

          {:ok, new_pre_val} ->
            case apply_counter_delta(
                   val_schema,
                   :from_zero,
                   new_pre_val,
                   new_post_val,
                   counter_fields,
                   percpu?
                 ) do
              :unchanged ->
                {:cont, {:ok, merged_cnt}}

              {:changed, delta_val} ->
                with {:ok, encoded} <- encode_val_or_percpu(val_schema, delta_val, percpu?),
                     :ok <- normalize_ok(put_cb.(new_obj, map_name, new_k_bin, encoded)) do
                  {:cont, {:ok, merged_cnt + 1}}
                else
                  {:error, reason} -> {:halt, {:error, reason}}
                end

              {:error, _} = err ->
                {:halt, err}
            end
        end

      {:ok, new_cur_raw} ->
        with {:ok, new_cur_val} <- decode_val_or_percpu(val_schema, new_cur_raw, percpu?) do
          pre_arg =
            case pre_state do
              :from_zero -> :from_zero
              {:ok, pre_val} -> pre_val
            end

          case apply_counter_delta(
                 val_schema,
                 new_cur_val,
                 pre_arg,
                 new_post_val,
                 counter_fields,
                 percpu?
               ) do
            :unchanged ->
              {:cont, {:ok, merged_cnt}}

            {:changed, merged_val} ->
              with {:ok, encoded} <- encode_val_or_percpu(val_schema, merged_val, percpu?),
                   :ok <- normalize_ok(put_cb.(new_obj, map_name, new_k_bin, encoded)) do
                {:cont, {:ok, merged_cnt + 1}}
              else
                {:error, reason} -> {:halt, {:error, reason}}
              end

            {:error, _} = err ->
              {:halt, err}
          end
        else
          {:error, _} = err -> {:halt, err}
        end

      {:error, _} = err ->
        {:halt, err}
    end
  end

  defp resolve_pre_decoded(rec, old_k_bin, old_pre_raw, new_val_schema, percpu?) do
    case Map.fetch(rec.pre_decoded_by_old_key, old_k_bin) do
      {:ok, {_new_k_bin, :lazy_identity}} ->
        with {:ok, decoded} <- decode_val_or_percpu(new_val_schema, old_pre_raw, percpu?) do
          {:ok, {:ok, decoded}}
        end

      {:ok, {_new_k_bin, pre_val}} ->
        {:ok, {:ok, pre_val}}

      :error ->
        # Key existed at pre-swap but was skipped (for example value was 0); treat post value as full delta
        {:ok, :from_zero}
    end
  end

  defp materialize_decoded(val_schema, raw, :lazy_identity, percpu?) do
    decode_val_or_percpu(val_schema, raw, percpu?)
  end

  defp materialize_decoded(_val_schema, _raw, decoded, _percpu?), do: {:ok, decoded}

  defp decode_val_or_percpu(val_schema, cpu_bins, true) when is_list(cpu_bins) do
    cpu_bins
    |> Enum.reduce_while({:ok, []}, fn bin, {:ok, acc} ->
      case Schema.decode(val_schema, bin) do
        {:ok, v} -> {:cont, {:ok, [v | acc]}}
        {:error, _} = err -> {:halt, err}
      end
    end)
    |> case do
      {:ok, rev} -> {:ok, Enum.reverse(rev)}
      {:error, _} = err -> err
    end
  end

  defp decode_val_or_percpu(val_schema, bin, false), do: Schema.decode(val_schema, bin)

  defp encode_val_or_percpu(val_schema, cpu_vals, true) when is_list(cpu_vals) do
    cpu_vals
    |> Enum.reduce_while({:ok, []}, fn val, {:ok, acc} ->
      case Schema.encode(val_schema, val) do
        {:ok, bin} -> {:cont, {:ok, [bin | acc]}}
        {:error, _} = err -> {:halt, err}
      end
    end)
    |> case do
      {:ok, rev} -> {:ok, Enum.reverse(rev)}
      {:error, _} = err -> err
    end
  end

  defp encode_val_or_percpu(val_schema, val, false), do: Schema.encode(val_schema, val)

  defp prepare_new_lookup(name, new_obj, %{lookup_entry: lookup_cb})
       when is_function(lookup_cb, 3) do
    {:ok, fn k_bin -> lookup_cb.(new_obj, name, k_bin) end}
  end

  defp prepare_new_lookup(name, new_obj, %{dump_entries: dump_cb}) do
    with {:ok, new_entries} <- dump_cb.(new_obj, name) do
      table = Map.new(new_entries)

      {:ok,
       fn k_bin ->
         case Map.fetch(table, k_bin) do
           {:ok, val} -> {:ok, val}
           :error -> :not_found
         end
       end}
    end
  end

  # ==================== Counter Delta Arithmetic ====================

  defp apply_counter_delta(val_schema, :from_zero, pre_vals, post_vals, counter_fields, true)
       when is_list(pre_vals) and is_list(post_vals) do
    if length(pre_vals) != length(post_vals) do
      {:error, {:percpu_slot_mismatch, length(pre_vals), length(post_vals)}}
    else
      apply_percpu_delta(
        val_schema,
        List.duplicate(:from_zero, length(post_vals)),
        pre_vals,
        post_vals,
        counter_fields
      )
    end
  end

  defp apply_counter_delta(val_schema, cur_vals, :from_zero, post_vals, counter_fields, true)
       when is_list(cur_vals) and is_list(post_vals) do
    if length(cur_vals) != length(post_vals) do
      {:error, {:percpu_slot_mismatch, length(cur_vals), length(post_vals)}}
    else
      apply_percpu_delta(
        val_schema,
        cur_vals,
        List.duplicate(:from_zero, length(post_vals)),
        post_vals,
        counter_fields
      )
    end
  end

  defp apply_counter_delta(val_schema, cur_vals, pre_vals, post_vals, counter_fields, true)
       when is_list(cur_vals) and is_list(pre_vals) and is_list(post_vals) do
    if length(cur_vals) != length(post_vals) or length(pre_vals) != length(post_vals) do
      {:error, {:percpu_slot_mismatch, {length(cur_vals), length(pre_vals), length(post_vals)}}}
    else
      apply_percpu_delta(val_schema, cur_vals, pre_vals, post_vals, counter_fields)
    end
  end

  defp apply_counter_delta(val_schema, cur_val, pre_val, post_val, counter_fields, false) do
    apply_single_delta(val_schema, cur_val, pre_val, post_val, counter_fields)
  end

  defp apply_percpu_delta(val_schema, cur_list, pre_list, post_list, counter_fields) do
    Enum.zip([cur_list, pre_list, post_list])
    |> Enum.reduce({[], false}, fn {c, pre, post}, {acc, changed?} ->
      case apply_single_delta(val_schema, c, pre, post, counter_fields) do
        {:changed, merged} ->
          {[merged | acc], true}

        :unchanged ->
          fallback = unchanged_fallback(val_schema, c, pre, post)
          {[fallback | acc], changed?}
      end
    end)
    |> case do
      {rev, true} -> {:changed, Enum.reverse(rev)}
      {_rev, false} -> :unchanged
    end
  end

  defp apply_single_delta(
         %Schema{kind: :primitive, spec: type},
         cur_val,
         pre_val,
         post_val,
         _counter_fields
       ) do
    if Schema.numeric_type?(type) do
      delta =
        case pre_val do
          :from_zero -> max(post_val, 0)
          pre when is_integer(pre) -> max(post_val - pre, 0)
        end

      if delta == 0 do
        :unchanged
      else
        base = if cur_val == :from_zero, do: 0, else: cur_val
        {:changed, clamp_numeric(type, base + delta)}
      end
    else
      :unchanged
    end
  end

  defp apply_single_delta(
         %Schema{kind: :struct, fields: fields, children: children},
         cur_val,
         pre_val,
         post_val,
         counter_fields
       ) do
    {merged_map, any_changed?} =
      Enum.reduce(fields, {%{}, false}, fn field, {acc, changed?} ->
        child = Map.fetch!(children, field.name)
        post_f = Map.fetch!(post_val, field.name)
        cur_f = if cur_val == :from_zero, do: :from_zero, else: Map.fetch!(cur_val, field.name)
        pre_f = if pre_val == :from_zero, do: :from_zero, else: Map.fetch!(pre_val, field.name)

        allowed? = is_nil(counter_fields) or MapSet.member?(counter_fields, field.name)

        if allowed? do
          case apply_single_delta(child, cur_f, pre_f, post_f, nil) do
            {:changed, merged_f} ->
              {Map.put(acc, field.name, merged_f), true}

            :unchanged ->
              fallback = unchanged_fallback(child, cur_f, pre_f, post_f)
              {Map.put(acc, field.name, fallback), changed?}
          end
        else
          fallback = unchanged_fallback(child, cur_f, pre_f, post_f)
          {Map.put(acc, field.name, fallback), changed?}
        end
      end)

    if any_changed?, do: {:changed, merged_map}, else: :unchanged
  end

  defp apply_single_delta(
         %Schema{kind: :tuple, fields: fields, children: children},
         cur_val,
         pre_val,
         post_val,
         _counter_fields
       ) do
    {rev_elems, any_changed?} =
      Enum.reduce(fields, {[], false}, fn field, {acc, changed?} ->
        child = Map.fetch!(children, field.name)
        idx = field.name
        post_f = elem(post_val, idx)
        cur_f = if cur_val == :from_zero, do: :from_zero, else: elem(cur_val, idx)
        pre_f = if pre_val == :from_zero, do: :from_zero, else: elem(pre_val, idx)

        case apply_single_delta(child, cur_f, pre_f, post_f, nil) do
          {:changed, merged_f} ->
            {[merged_f | acc], true}

          :unchanged ->
            fallback = unchanged_fallback(child, cur_f, pre_f, post_f)
            {[fallback | acc], changed?}
        end
      end)

    if any_changed? do
      {:changed, rev_elems |> Enum.reverse() |> List.to_tuple()}
    else
      :unchanged
    end
  end

  defp apply_single_delta(_schema, _cur, _pre, _post, _counter_fields), do: :unchanged

  defp unchanged_fallback(_schema, cur, _pre, _post) when cur != :from_zero, do: cur
  defp unchanged_fallback(_schema, :from_zero, :from_zero, post), do: post

  defp unchanged_fallback(%Schema{kind: :primitive, spec: type}, :from_zero, _pre, post) do
    if Schema.numeric_type?(type), do: 0, else: post
  end

  defp unchanged_fallback(
         %Schema{kind: :struct, fields: fields, children: children},
         :from_zero,
         pre,
         post
       ) do
    Map.new(fields, fn f ->
      child = Map.fetch!(children, f.name)

      {f.name,
       unchanged_fallback(child, :from_zero, Map.fetch!(pre, f.name), Map.fetch!(post, f.name))}
    end)
  end

  defp unchanged_fallback(
         %Schema{kind: :tuple, fields: fields, children: children},
         :from_zero,
         pre,
         post
       ) do
    fields
    |> Enum.map(fn f ->
      child = Map.fetch!(children, f.name)
      unchanged_fallback(child, :from_zero, elem(pre, f.name), elem(post, f.name))
    end)
    |> List.to_tuple()
  end

  defp unchanged_fallback(_schema, :from_zero, _pre, post), do: post

  defp clamp_numeric(type, value) do
    {:ok, {min_v, max_v}} = Schema.numeric_bounds(type)

    cond do
      value > max_v -> max_v
      value < min_v -> min_v
      true -> value
    end
  end

  defp normalize_ok(:ok), do: :ok
  defp normalize_ok({:ok, _}), do: :ok
  defp normalize_ok({:error, _} = err), do: err
  defp normalize_ok(other), do: {:error, {:unexpected_callback_return, other}}
end
