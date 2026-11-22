defmodule Refract.Globals do
  @moduledoc """
  BTF-driven pre-load patching and post-load read/write access for eBPF
  `.rodata`, `.data`, and `.bss` global variables.

      {:ok, srv} =
        Refract.attach({:c, src}, :auto,
          globals: %{target_pid: 1234, enabled: true, target_comm: "nginx", ports: [80, 443]}
        )

      {:ok, 1234} = Refract.get_global(srv, :target_pid)
      :ok = Refract.put_global(srv, :enabled, false)
  """

  alias Refract.Map, as: BpfMap
  alias Refract.Native
  alias Refract.Schema

  @type global_type ::
          :bool
          | :u8
          | :u16
          | :u32
          | :u64
          | :i8
          | :i16
          | :i32
          | :i64
          | :be16
          | :be32
          | :be64
          | {:string, pos_integer()}
          | {:bytes, pos_integer()}
          | {:array, global_type(), pos_integer()}
          | {:raw, non_neg_integer()}

  @type entry :: %{
          name: String.t(),
          map_name: String.t(),
          offset: non_neg_integer(),
          size: non_neg_integer(),
          type: global_type(),
          readonly: boolean()
        }

  @zero_key <<0::little-unsigned-32>>

  @doc """
  Lists all BTF-described global variables in an opened or loaded object.

      {:ok, [%{name: "target_pid", map_name: ".rodata", offset: 0, size: 4, type: :u32, readonly: true}]} =
        Refract.Globals.list(obj)
  """
  @spec list(reference()) :: {:ok, [entry()]} | {:error, term()}
  def list(object) do
    Native.object_globals_info(object)
  end

  @doc """
  Returns a map of `%{global_name => entry}` indexed by string variable name.

      {:ok, %{"target_pid" => entry}} = Refract.Globals.info(obj)
  """
  @spec info(reference()) :: {:ok, %{String.t() => entry()}} | {:error, term()}
  def info(object) do
    with {:ok, entries} <- list(object) do
      {:ok, Map.new(entries, &{&1.name, &1})}
    end
  end

  @doc """
  Patches global variable overrides into an opened (unloaded) object's internal
  `.rodata`, `.data`, and `.bss` maps prior to `bpf_object__load`.

      :ok = Refract.Globals.apply_globals(obj, %{target_pid: 42, target_comm: "sshd"})

  Options:
    * `:ignore_unknown` - when `true`, skips keys absent from object BTF
      (default `false`, failing with `{:error, {:unknown_global, name, available}}`)
    * `:layout` - optional pre-fetched `%{name => entry}` map
    * `:read_initial` - optional `fn(obj, map_name) -> {:ok, bin} | {:error, term()}`
    * `:write_initial` - optional `fn(obj, map_name, bin) -> :ok | {:error, term()}`
  """
  @spec apply_globals(term(), map() | keyword(), keyword()) :: :ok | {:error, term()}
  def apply_globals(object, overrides, opts \\ []) when is_list(opts) do
    with {:ok, normalized} <- normalize_overrides(overrides) do
      if map_size(normalized) == 0 do
        :ok
      else
        ignore_unknown = Keyword.get(opts, :ignore_unknown, false)
        read_fn = Keyword.get(opts, :read_initial, &Native.map_initial_value/2)
        write_fn = Keyword.get(opts, :write_initial, &Native.map_set_initial_value/3)

        with {:ok, layout} <- resolve_layout(object, opts),
             {:ok, patches_by_map} <- plan_patches(normalized, layout, ignore_unknown) do
          apply_patches_by_map(object, patches_by_map, read_fn, write_fn)
        end
      end
    end
  end

  @doc """
  Reads and decodes a single global variable from a loaded object.

      {:ok, "nginx"} = Refract.Globals.get_global(obj, :target_comm)
  """
  @spec get_global(term(), atom() | String.t(), keyword()) :: {:ok, term()} | {:error, term()}
  def get_global(object, name, opts \\ [])
      when (is_atom(name) or is_binary(name)) and is_list(opts) do
    key_name = normalize_name(name)
    lookup_fn = Keyword.get(opts, :lookup_map, &BpfMap.lookup/3)

    with {:ok, layout} <- resolve_layout(object, opts),
         {:ok, entry} <- fetch_entry(layout, key_name),
         {:ok, sec_bin} <- lookup_fn.(object, entry.map_name, @zero_key),
         {:ok, slice} <- slice_field(sec_bin, entry) do
      decode_value(entry.type, entry.size, slice)
    end
  end

  @doc """
  Reads and decodes all BTF-described global variables from a loaded object.

      {:ok, %{"enabled" => true, "target_pid" => 1234}} = Refract.Globals.get_globals(obj)
  """
  @spec get_globals(term(), keyword()) :: {:ok, %{String.t() => term()}} | {:error, term()}
  def get_globals(object, opts \\ []) when is_list(opts) do
    lookup_fn = Keyword.get(opts, :lookup_map, &BpfMap.lookup/3)

    with {:ok, layout} <- resolve_layout(object, opts) do
      by_map = Enum.group_by(Map.values(layout), & &1.map_name)

      Enum.reduce_while(by_map, {:ok, %{}}, fn {map_name, entries}, {:ok, acc} ->
        case lookup_fn.(object, map_name, @zero_key) do
          {:ok, sec_bin} ->
            decode_section_entries(entries, sec_bin, acc)

          {:error, _} = err ->
            {:halt, err}
        end
      end)
    end
  end

  @doc """
  Updates a mutable (`.data` or `.bss`) global variable on a loaded object via
  read-modify-write.

  Rejects `.rodata` globals with `{:error, {:readonly_global, name, hint}}`.

      :ok = Refract.Globals.put_global(obj, :enabled, true)
  """
  @spec put_global(term(), atom() | String.t(), term(), keyword()) :: :ok | {:error, term()}
  def put_global(object, name, value, opts \\ [])
      when (is_atom(name) or is_binary(name)) and is_list(opts) do
    key_name = normalize_name(name)
    lookup_fn = Keyword.get(opts, :lookup_map, &BpfMap.lookup/3)
    update_fn = Keyword.get(opts, :update_map, &BpfMap.update/5)

    with {:ok, layout} <- resolve_layout(object, opts),
         {:ok, entry} <- fetch_entry(layout, key_name),
         :ok <- ensure_writable(entry),
         {:ok, encoded} <- encode_value(entry.type, entry.size, value),
         {:ok, sec_bin} <- lookup_fn.(object, entry.map_name, @zero_key),
         {:ok, patched} <- patch_bytes(sec_bin, entry, encoded) do
      update_fn.(object, entry.map_name, @zero_key, patched, :any)
    end
  end

  @doc """
  Encodes an Elixir value into exact little-endian `bpfel` bytes for a BTF
  global variable type.

      {:ok, <<1>>} = Refract.Globals.encode_value(:bool, 1, true)
      {:ok, <<"nginx", 0, 0, 0>>} = Refract.Globals.encode_value({:string, 8}, 8, "nginx")
  """
  @spec encode_value(global_type(), non_neg_integer(), term()) ::
          {:ok, binary()} | {:error, term()}
  def encode_value({:raw, size}, expected_size, value) when is_binary(value) do
    target = if expected_size > 0, do: expected_size, else: size

    if byte_size(value) == target do
      {:ok, value}
    else
      {:error, {:invalid_byte_length, %{expected: target, actual: byte_size(value)}}}
    end
  end

  def encode_value({:raw, size}, _expected_size, value) do
    {:error, {:invalid_value, {:raw, size}, value}}
  end

  def encode_value(type, _size, {_, _, _, _} = ipv4_tuple)
      when type in [:u32, :be32, {:bytes, 4}] do
    Schema.encode(:ipv4, ipv4_tuple)
  end

  def encode_value(type, _size, ip_str)
      when type in [:be32, :u32] and is_binary(ip_str) do
    Schema.encode(:ipv4, ip_str)
  end

  def encode_value({:bytes, 16}, _size, {_, _, _, _, _, _, _, _} = ipv6_tuple) do
    Schema.encode(:ipv6, ipv6_tuple)
  end

  def encode_value({:bytes, 16}, _size, ip6_str)
      when is_binary(ip6_str) and byte_size(ip6_str) != 16 do
    Schema.encode(:ipv6, ip6_str)
  end

  def encode_value({:bytes, 6}, _size, {_, _, _, _, _, _} = mac_tuple) do
    Schema.encode(:mac, mac_tuple)
  end

  def encode_value({:bytes, 6}, _size, mac_str)
      when is_binary(mac_str) and byte_size(mac_str) == 17 do
    Schema.encode(:mac, mac_str)
  end

  def encode_value(type, size, value) do
    with {:ok, bin} <- Schema.encode(type, value) do
      if size == 0 or byte_size(bin) == size do
        {:ok, bin}
      else
        {:error, {:invalid_byte_length, %{expected: size, actual: byte_size(bin)}}}
      end
    end
  end

  @doc """
  Decodes exact `bpfel` bytes into an Elixir value for a BTF global variable
  type.

      {:ok, "nginx"} = Refract.Globals.decode_value({:string, 8}, 8, <<"nginx", 0, 0, 0>>)
  """
  @spec decode_value(global_type(), non_neg_integer(), binary()) ::
          {:ok, term()} | {:error, term()}
  def decode_value({:raw, size}, expected_size, bin) when is_binary(bin) do
    target = if expected_size > 0, do: expected_size, else: size

    if byte_size(bin) == target do
      {:ok, bin}
    else
      {:error, {:invalid_byte_length, %{expected: target, actual: byte_size(bin)}}}
    end
  end

  def decode_value(type, _size, bin) when is_binary(bin) do
    Schema.decode(type, bin)
  end

  @doc """
  Normalizes a globals override map or keyword list into `%{String.t() => term()}`.
  """
  @spec normalize_overrides(map() | keyword() | nil) ::
          {:ok, %{String.t() => term()}} | {:error, term()}
  def normalize_overrides(nil), do: {:ok, %{}}

  def normalize_overrides(overrides) when is_map(overrides) do
    Enum.reduce_while(overrides, {:ok, %{}}, fn {k, v}, {:ok, acc} ->
      case safe_name(k) do
        {:ok, name} -> {:cont, {:ok, Map.put(acc, name, v)}}
        {:error, _} = err -> {:halt, err}
      end
    end)
  end

  def normalize_overrides(overrides) when is_list(overrides) do
    if Keyword.keyword?(overrides) do
      overrides |> Map.new() |> normalize_overrides()
    else
      {:error, {:invalid_globals, overrides}}
    end
  end

  def normalize_overrides(other), do: {:error, {:invalid_globals, other}}

  # ==================== Internal Helpers ====================

  defp resolve_layout(object, opts) do
    case Keyword.fetch(opts, :layout) do
      {:ok, layout} when is_map(layout) -> {:ok, layout}
      {:ok, entries} when is_list(entries) -> {:ok, Map.new(entries, &{&1.name, &1})}
      :error -> info(object)
    end
  end

  defp plan_patches(normalized, layout, ignore_unknown) do
    available = layout |> Map.keys() |> Enum.sort()

    Enum.reduce_while(normalized, {:ok, %{}}, fn {name, value}, {:ok, by_map} ->
      case Map.fetch(layout, name) do
        :error when ignore_unknown ->
          {:cont, {:ok, by_map}}

        :error ->
          {:halt, {:error, {:unknown_global, name, available}}}

        {:ok, entry} ->
          case encode_value(entry.type, entry.size, value) do
            {:ok, encoded} ->
              updated =
                Map.update(by_map, entry.map_name, [{entry, encoded}], &[{entry, encoded} | &1])

              {:cont, {:ok, updated}}

            {:error, reason} ->
              {:halt, {:error, {:invalid_global_value, name, reason}}}
          end
      end
    end)
  end

  defp apply_patches_by_map(object, patches_by_map, read_fn, write_fn) do
    Enum.reduce_while(patches_by_map, :ok, fn {map_name, patches}, :ok ->
      with {:ok, sec_bin} <- read_fn.(object, map_name),
           {:ok, patched} <- apply_section_patches(sec_bin, patches),
           :ok <- write_fn.(object, map_name, patched) do
        {:cont, :ok}
      else
        {:error, _} = err -> {:halt, err}
      end
    end)
  end

  defp apply_section_patches(sec_bin, patches) do
    Enum.reduce_while(patches, {:ok, sec_bin}, fn {entry, encoded}, {:ok, acc_bin} ->
      case patch_bytes(acc_bin, entry, encoded) do
        {:ok, next_bin} -> {:cont, {:ok, next_bin}}
        {:error, _} = err -> {:halt, err}
      end
    end)
  end

  defp patch_bytes(sec_bin, %{name: name, offset: off, size: sz}, encoded) do
    total = byte_size(sec_bin)

    cond do
      byte_size(encoded) != sz ->
        {:error, {:invalid_global_size, name, %{expected: sz, actual: byte_size(encoded)}}}

      off < 0 or off + sz > total ->
        {:error, {:global_out_of_bounds, name, %{offset: off, size: sz, section_size: total}}}

      true ->
        prefix = binary_part(sec_bin, 0, off)
        suffix_off = off + sz
        suffix = binary_part(sec_bin, suffix_off, total - suffix_off)
        {:ok, <<prefix::binary, encoded::binary, suffix::binary>>}
    end
  end

  defp slice_field(sec_bin, %{name: name, offset: off, size: sz}) do
    total = byte_size(sec_bin)

    if off >= 0 and off + sz <= total do
      {:ok, binary_part(sec_bin, off, sz)}
    else
      {:error, {:global_out_of_bounds, name, %{offset: off, size: sz, section_size: total}}}
    end
  end

  defp decode_section_entries(entries, sec_bin, acc) do
    Enum.reduce_while(entries, {:ok, acc}, fn entry, {:ok, map_acc} ->
      with {:ok, slice} <- slice_field(sec_bin, entry),
           {:ok, decoded} <- decode_value(entry.type, entry.size, slice) do
        {:cont, {:ok, Map.put(map_acc, entry.name, decoded)}}
      else
        {:error, _} = err -> {:halt, err}
      end
    end)
    |> case do
      {:ok, next_acc} -> {:cont, {:ok, next_acc}}
      {:error, _} = err -> {:halt, err}
    end
  end

  defp fetch_entry(layout, name) do
    case Map.fetch(layout, name) do
      {:ok, entry} -> {:ok, entry}
      :error -> {:error, {:unknown_global, name, layout |> Map.keys() |> Enum.sort()}}
    end
  end

  defp ensure_writable(%{readonly: true, name: name, map_name: map_name}) do
    hint =
      "global #{inspect(name)} is in read-only section #{inspect(map_name)}; " <>
        "update it via hot_swap(server, source, globals: %{#{name}: new_val})"

    {:error, {:readonly_global, name, hint}}
  end

  defp ensure_writable(_entry), do: :ok

  defp normalize_name(name) when is_atom(name), do: Atom.to_string(name)
  defp normalize_name(name) when is_binary(name), do: name

  defp safe_name(k) when is_atom(k) and not is_nil(k) and not is_boolean(k),
    do: {:ok, Atom.to_string(k)}

  defp safe_name(k) when is_binary(k) and byte_size(k) > 0, do: {:ok, k}
  defp safe_name(other), do: {:error, {:invalid_global_name, other}}
end
