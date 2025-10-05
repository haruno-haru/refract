defmodule Refract.Map do
  @moduledoc """
  Operations on eBPF maps belonging to a loaded object or opened from bpffs
  via `open_pinned/1`, including native per-CPU map lookups and updates.
  """

  alias Refract.Native

  @type update_flag :: non_neg_integer() | :any | :noexist | :exist

  @doc """
  Returns `{:ok, count}` with the number of possible CPUs reported by
  `libbpf_num_possible_cpus()`.
  """
  def num_possible_cpus do
    Native.num_possible_cpus()
  end

  @doc """
  Looks up an entry by binary key on a pinned map handle.
  """
  def lookup(pinned_map, key_bin) when is_binary(key_bin) do
    Native.pinned_map_lookup(pinned_map, key_bin)
  end

  @doc """
  Looks up a map entry by its binary key on a loaded object.
  """
  def lookup(object, map_name, key_bin) when is_binary(map_name) and is_binary(key_bin) do
    Native.map_lookup(object, map_name, key_bin)
  end

  @doc """
  Updates an entry on a pinned map handle with default flags (`:any`).
  """
  def update(pinned_map, key_bin, val_bin) when is_binary(key_bin) and is_binary(val_bin) do
    Native.pinned_map_update(pinned_map, key_bin, val_bin, 0)
  end

  @doc """
  Updates an entry on a pinned map handle with explicit `flags`, or updates a
  map on a loaded object with default flags (`:any`).
  """
  def update(pinned_map, key_bin, val_bin, flags)
      when is_binary(key_bin) and is_binary(val_bin) and (is_atom(flags) or is_integer(flags)) do
    Native.pinned_map_update(pinned_map, key_bin, val_bin, normalize_flags(flags))
  end

  def update(object, map_name, key_bin, val_bin)
      when is_binary(map_name) and is_binary(key_bin) and is_binary(val_bin) do
    Native.map_update(object, map_name, key_bin, val_bin, 0)
  end

  @doc """
  Updates a map entry on a loaded object with `key_bin`, `val_bin`, and `flags`.

  `flags` accepts `:any` (`0`), `:noexist` (`1`), `:exist` (`2`), or a raw
  non-negative integer bitmask passed to `bpf_map_update_elem`.
  """
  def update(object, map_name, key_bin, val_bin, flags)
      when is_binary(map_name) and is_binary(key_bin) and is_binary(val_bin) do
    Native.map_update(object, map_name, key_bin, val_bin, normalize_flags(flags))
  end

  @doc """
  Deletes an entry by binary key on a pinned map handle.
  """
  def delete(pinned_map, key_bin) when is_binary(key_bin) do
    Native.pinned_map_delete(pinned_map, key_bin)
  end

  @doc """
  Deletes a map entry by its binary key on a loaded object.
  """
  def delete(object, map_name, key_bin) when is_binary(map_name) and is_binary(key_bin) do
    Native.map_delete(object, map_name, key_bin)
  end

  @doc """
  Looks up a per-CPU entry on a pinned map handle, returning
  `{:ok, [cpu0_bin, cpu1_bin, ...]}` (trimmed to `value_size` per CPU) or
  `:not_found`.
  """
  def lookup_percpu(pinned_map, key_bin) when is_binary(key_bin) do
    Native.pinned_map_lookup_percpu(pinned_map, key_bin)
  end

  @doc """
  Looks up a per-CPU entry (`PERCPU_ARRAY`, `PERCPU_HASH`, `LRU_PERCPU_HASH`,
  or `PERCPU_CGROUP_STORAGE`) on a loaded object, returning
  `{:ok, [cpu0_bin, cpu1_bin, ...]}` (trimmed to `value_size` per CPU) or
  `:not_found`.
  """
  def lookup_percpu(object, map_name, key_bin) when is_binary(map_name) and is_binary(key_bin) do
    Native.map_lookup_percpu(object, map_name, key_bin)
  end

  @doc """
  Sums a per-CPU `u64` value directly in C across all possible CPUs on a pinned
  map handle, returning `{:ok, total_u64}` or `:not_found`.
  """
  def lookup_percpu_sum_u64(pinned_map, key_bin) when is_binary(key_bin) do
    Native.pinned_map_lookup_percpu_sum_u64(pinned_map, key_bin)
  end

  @doc """
  Sums a per-CPU `u64` value directly in C across all possible CPUs without
  allocating per-CPU Erlang binaries, returning `{:ok, total_u64}` or
  `:not_found`.
  """
  def lookup_percpu_sum_u64(object, map_name, key_bin)
      when is_binary(map_name) and is_binary(key_bin) do
    Native.map_lookup_percpu_sum_u64(object, map_name, key_bin)
  end

  @doc """
  Updates a per-CPU entry on a pinned map handle with default flags (`:any`).

  `values_or_bin` may be a list of `num_possible_cpus` binaries (each of size
  `value_size`) or a single binary broadcast uniformly across all CPUs.
  """
  def update_percpu(pinned_map, key_bin, values_or_bin)
      when is_binary(key_bin) and (is_binary(values_or_bin) or is_list(values_or_bin)) do
    Native.pinned_map_update_percpu(pinned_map, key_bin, values_or_bin, 0)
  end

  @doc """
  Updates a per-CPU entry on a pinned map handle with explicit `flags`, or on a
  loaded object with default flags (`:any`).
  """
  def update_percpu(pinned_map, key_bin, values_or_bin, flags)
      when is_binary(key_bin) and (is_binary(values_or_bin) or is_list(values_or_bin)) and
             (is_atom(flags) or is_integer(flags)) do
    Native.pinned_map_update_percpu(pinned_map, key_bin, values_or_bin, normalize_flags(flags))
  end

  def update_percpu(object, map_name, key_bin, values_or_bin)
      when is_binary(map_name) and is_binary(key_bin) and
             (is_binary(values_or_bin) or is_list(values_or_bin)) do
    Native.map_update_percpu(object, map_name, key_bin, values_or_bin, 0)
  end

  @doc """
  Updates a per-CPU entry on a loaded object with explicit `flags`.

  `values_or_bin` may be a list of `num_possible_cpus` binaries (each of size
  `value_size`) or a single binary broadcast uniformly across all CPUs.
  """
  def update_percpu(object, map_name, key_bin, values_or_bin, flags)
      when is_binary(map_name) and is_binary(key_bin) and
             (is_binary(values_or_bin) or is_list(values_or_bin)) do
    Native.map_update_percpu(object, map_name, key_bin, values_or_bin, normalize_flags(flags))
  end

  @doc """
  Reads up to `max_entries` entries using `bpf_map_lookup_batch` in chunks of
  `batch_size`.
  """
  def lookup_batch(object, map_name, batch_size \\ 64, max_entries \\ 1024)
      when is_binary(map_name) and is_integer(batch_size) and is_integer(max_entries) do
    Native.map_lookup_batch(object, map_name, batch_size, max_entries)
  end

  @doc """
  Pins a loaded map to a bpffs path under `/sys/fs/bpf/` via `bpf_map__pin`.
  """
  def pin(object, map_name, path) when is_binary(map_name) and is_binary(path) do
    Native.map_pin(object, map_name, path)
  end

  @doc """
  Unpins a loaded map from a bpffs path via `bpf_map__unpin`.
  """
  def unpin(object, map_name, path) when is_binary(map_name) and is_binary(path) do
    Native.map_unpin(object, map_name, path)
  end

  @doc """
  Opens a pinned BPF map from bpffs via `bpf_obj_get` and returns an RAII
  pinned map handle usable with `lookup/2`, `update/3..4`, `delete/2`,
  `lookup_percpu/2`, `lookup_percpu_sum_u64/2`, `update_percpu/3..4`, `fd/1`,
  `info/1`, `reuse_fd/3`, and `Refract.RingBuf.open/1`.
  """
  def open_pinned(path) when is_binary(path) do
    Native.map_open_pinned(path)
  end

  @doc """
  Explicitly closes a pinned map handle's file descriptor without unpinning it
  from bpffs.
  """
  def close(pinned_map) do
    Native.pinned_map_close(pinned_map)
  end

  @doc """
  Reuses an existing map file descriptor on an opened/unloaded object prior to
  `bpf_object__load`, preserving live kernel map state across hot-swaps or
  restarts.

  `source` may be a raw FD integer, a `{source_object, source_map_name}` tuple,
  an active `Refract.RingBuf` handle, or an opened pinned map handle.
  """
  def reuse_fd(object, map_name, source) when is_binary(map_name) do
    Native.map_reuse_fd(object, map_name, source)
  end

  @doc """
  Returns the kernel file descriptor for a pinned map handle.
  """
  def fd(pinned_map) do
    Native.pinned_map_fd(pinned_map)
  end

  @doc """
  Returns the kernel file descriptor for a loaded map.
  """
  def fd(object, map_name) when is_binary(map_name) do
    Native.map_fd(object, map_name)
  end

  @doc """
  Returns kernel metadata for a pinned map handle.
  """
  def info(pinned_map) do
    Native.pinned_map_info(pinned_map)
  end

  @doc """
  Returns kernel metadata (`id`, `type_id`, `key_size`, `value_size`,
  `max_entries`, `name`) for a loaded map.
  """
  def info(object, map_name) when is_binary(map_name) do
    Native.map_info(object, map_name)
  end

  defp normalize_flags(:any), do: 0
  defp normalize_flags(:noexist), do: 1
  defp normalize_flags(:exist), do: 2
  defp normalize_flags(flags) when is_integer(flags) and flags >= 0, do: flags
end
