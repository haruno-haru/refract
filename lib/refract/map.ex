defmodule Refract.Map do
  @moduledoc """
  Operations on eBPF maps belonging to a loaded or opened object.
  """

  alias Refract.Native

  @type update_flag :: non_neg_integer() | :any | :noexist | :exist

  @doc """
  Looks up a map entry by its binary key.
  """
  def lookup(object, map_name, key_bin) when is_binary(map_name) and is_binary(key_bin) do
    Native.map_lookup(object, map_name, key_bin)
  end

  @doc """
  Updates a map entry with `key_bin` and `val_bin`.

  `flags` accepts `:any` (`0`), `:noexist` (`1`), `:exist` (`2`), or a raw
  non-negative integer bitmask passed to `bpf_map_update_elem`.
  """
  def update(object, map_name, key_bin, val_bin, flags \\ 0)
      when is_binary(map_name) and is_binary(key_bin) and is_binary(val_bin) do
    Native.map_update(object, map_name, key_bin, val_bin, normalize_flags(flags))
  end

  @doc """
  Deletes a map entry by its binary key.
  """
  def delete(object, map_name, key_bin) when is_binary(map_name) and is_binary(key_bin) do
    Native.map_delete(object, map_name, key_bin)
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
  Reuses an existing map file descriptor on an unopened/unloaded object prior
  to `bpf_object__load`, preserving live kernel map state across hot-swaps.

  `source` may be a raw FD integer, a `{source_object, source_map_name}` tuple,
  or an active `Refract.RingBuf` resource.
  """
  def reuse_fd(object, map_name, source) when is_binary(map_name) do
    Native.map_reuse_fd(object, map_name, source)
  end

  @doc """
  Returns the kernel file descriptor for a loaded map.
  """
  def fd(object, map_name) when is_binary(map_name) do
    Native.map_fd(object, map_name)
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
