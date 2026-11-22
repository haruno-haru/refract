defmodule Refract.Map do
  @moduledoc """
  Operations on eBPF maps belonging to a loaded object or opened from bpffs
  via `open_pinned/1`, including native per-CPU map lookups and updates.
  """

  import Bitwise

  alias Refract.Native

  @type update_flag :: non_neg_integer() | :any | :noexist | :exist
  @type ipv4_tuple :: {0..255, 0..255, 0..255, 0..255}
  @type cidr_input :: binary() | {ipv4_tuple(), 0..32} | {binary(), 0..32}

  @default_dump_batch_size 256
  @max_dump_batch_size 65_536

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
  Returns kernel metadata (`id`, `type`, `type_id`, `key_size`, `value_size`,
  `max_entries`, `name`) for a loaded map.
  """
  def info(object, map_name) when is_binary(map_name) do
    Native.map_info(object, map_name)
  end

  @doc """
  Reads initial bytes of an internal map (`.rodata`, `.data`, `.bss`) before or
  after load via `bpf_map__initial_value`.

      {:ok, bin} = Refract.Map.initial_value(obj, ".rodata")
  """
  def initial_value(object, map_name) when is_binary(map_name) do
    Native.map_initial_value(object, map_name)
  end

  @doc """
  Overwrites initial bytes of an internal map (`.rodata`, `.data`, `.bss`)
  prior to `bpf_object__load` via `bpf_map__set_initial_value`.

      :ok = Refract.Map.set_initial_value(obj, ".rodata", patched_bin)
  """
  def set_initial_value(object, map_name, data) when is_binary(map_name) and is_binary(data) do
    Native.map_set_initial_value(object, map_name, data)
  end

  @doc """
  Inserts a program into a pinned `BPF_MAP_TYPE_PROG_ARRAY` tail-call slot.

  `prog_ref` may be `{object, prog_name}` or a positive program FD integer.

      :ok = Refract.Map.put_prog(pinned_progs, 0, {obj, "tail_handler"})
  """
  def put_prog(pinned_map, slot, prog_ref)
      when is_integer(slot) and slot >= 0 and slot <= 0xFFFF_FFFF do
    Native.pinned_map_put_prog(pinned_map, slot, normalize_prog_ref(nil, prog_ref))
  end

  @doc """
  Inserts a program into a `BPF_MAP_TYPE_PROG_ARRAY` tail-call slot on `object`.

  `prog_ref` may be a program name binary in `object`, `{other_obj, prog_name}`,
  or a positive program FD integer.

      :ok = Refract.Map.put_prog(obj, "jump_table", 0, "handle_v2")
      :ok = Refract.Map.put_prog(obj, "jump_table", 1, {other_obj, "other_prog"})
  """
  def put_prog(object, map_name, slot, prog_ref)
      when is_binary(map_name) and is_integer(slot) and slot >= 0 and slot <= 0xFFFF_FFFF do
    Native.map_put_prog(object, map_name, slot, normalize_prog_ref(object, prog_ref))
  end

  @doc """
  Removes a program from a pinned `BPF_MAP_TYPE_PROG_ARRAY` slot.
  """
  def delete_prog(pinned_map, slot) when is_integer(slot) and slot >= 0 and slot <= 0xFFFF_FFFF do
    delete(pinned_map, <<slot::little-unsigned-32>>)
  end

  @doc """
  Removes a program from a `BPF_MAP_TYPE_PROG_ARRAY` slot on `object`.
  """
  def delete_prog(object, map_name, slot)
      when is_binary(map_name) and is_integer(slot) and slot >= 0 and slot <= 0xFFFF_FFFF do
    delete(object, map_name, <<slot::little-unsigned-32>>)
  end

  @doc """
  Reads the kernel program ID stored in a pinned `BPF_MAP_TYPE_PROG_ARRAY` slot.

  Note: kernel `BPF_MAP_LOOKUP_ELEM` on a `PROG_ARRAY` returns `prog->aux->id`
  (not a file descriptor).
  """
  def lookup_prog_id(pinned_map, slot)
      when is_integer(slot) and slot >= 0 and slot <= 0xFFFF_FFFF do
    with {:ok, <<prog_id::little-unsigned-32>>} <-
           lookup(pinned_map, <<slot::little-unsigned-32>>) do
      {:ok, prog_id}
    end
  end

  @doc """
  Reads the kernel program ID stored in a `BPF_MAP_TYPE_PROG_ARRAY` slot on
  `object`.

      {:ok, prog_id} = Refract.Map.lookup_prog_id(obj, "jump_table", 0)
  """
  def lookup_prog_id(object, map_name, slot)
      when is_binary(map_name) and is_integer(slot) and slot >= 0 and slot <= 0xFFFF_FFFF do
    with {:ok, <<prog_id::little-unsigned-32>>} <-
           lookup(object, map_name, <<slot::little-unsigned-32>>) do
      {:ok, prog_id}
    end
  end

  defp normalize_prog_ref(_obj, fd) when is_integer(fd), do: fd

  defp normalize_prog_ref(_obj, {target_obj, pname}) when is_binary(pname),
    do: {target_obj, pname}

  defp normalize_prog_ref(obj, pname) when is_binary(pname) and not is_nil(obj), do: {obj, pname}
  defp normalize_prog_ref(_obj, other), do: other

  @doc """
  Encodes an IPv4 CIDR string (e.g. `"10.0.0.0/8"`) or `{ip, prefix_len}` tuple
  into a Linux `BPF_MAP_TYPE_LPM_TRIE` 8-byte key binary
  (`<<prefix_len::32-little, a, b, c, d>>`), masking host bits cleanly.

  Raises `ArgumentError` on malformed CIDRs or out-of-range prefix lengths.
  """
  @spec lpm_ipv4_key(cidr_input()) :: <<_::64>>
  def lpm_ipv4_key(cidr) when is_binary(cidr) do
    case parse_cidr(cidr) do
      {:ok, {{a, b, c, d}, prefix_len}} ->
        <<prefix_len::little-unsigned-32, a::8, b::8, c::8, d::8>>

      {:error, :invalid_cidr} ->
        raise ArgumentError, "invalid IPv4 CIDR: #{inspect(cidr)}"
    end
  end

  def lpm_ipv4_key({ip, prefix_len}) do
    lpm_ipv4_key(ip, prefix_len)
  end

  def lpm_ipv4_key(other) do
    raise ArgumentError, "invalid IPv4 CIDR: #{inspect(other)}"
  end

  @doc """
  Encodes an IPv4 tuple (e.g. `{10, 0, 0, 0}`) or dotted-quad IPv4 string and a
  `prefix_len` (`0..32`) into a Linux `BPF_MAP_TYPE_LPM_TRIE` key binary,
  masking host bits cleanly.

  Raises `ArgumentError` on invalid addresses or prefix lengths outside `0..32`.
  """
  @spec lpm_ipv4_key(ipv4_tuple() | binary(), 0..32) :: <<_::64>>
  def lpm_ipv4_key(ip, prefix_len) do
    case encode_lpm_ipv4_tuple_or_str(ip, prefix_len) do
      {:ok, key_bin} ->
        key_bin

      {:error, :invalid_cidr} ->
        raise ArgumentError, "invalid IPv4 LPM key: #{inspect({ip, prefix_len})}"
    end
  end

  @doc """
  Strictly parses an IPv4 CIDR string into `{:ok, {{a, b, c, d}, prefix_len}}`
  with host bits masked to zero, or returns `{:error, :invalid_cidr}`.
  """
  @spec parse_cidr(term()) :: {:ok, {ipv4_tuple(), 0..32}} | {:error, :invalid_cidr}
  def parse_cidr(cidr) when is_binary(cidr) do
    with [ip_str, prefix_str] <- String.split(cidr, "/"),
         {:ok, ip} <- parse_ipv4_strict(ip_str),
         {:ok, prefix_len} <- parse_prefix_len(prefix_str) do
      {:ok, {mask_ipv4(ip, prefix_len), prefix_len}}
    else
      _ -> {:error, :invalid_cidr}
    end
  end

  def parse_cidr(_), do: {:error, :invalid_cidr}

  @doc """
  Decodes an 8-byte Linux `BPF_MAP_TYPE_LPM_TRIE` IPv4 key binary into
  `{:ok, {{a, b, c, d}, prefix_len}}`.
  """
  @spec decode_lpm_ipv4_key(term()) ::
          {:ok, {ipv4_tuple(), 0..32}} | {:error, :invalid_lpm_ipv4_key}
  def decode_lpm_ipv4_key(<<prefix_len::little-unsigned-32, a::8, b::8, c::8, d::8>>)
      when prefix_len <= 32 do
    {:ok, {{a, b, c, d}, prefix_len}}
  end

  def decode_lpm_ipv4_key(_), do: {:error, :invalid_lpm_ipv4_key}

  @doc """
  Formats an 8-byte Linux `BPF_MAP_TYPE_LPM_TRIE` IPv4 key binary into a CIDR
  string such as `"10.0.0.0/8"`.
  """
  @spec format_lpm_ipv4_key(term()) :: {:ok, binary()} | {:error, :invalid_lpm_ipv4_key}
  def format_lpm_ipv4_key(key_bin) do
    with {:ok, {{a, b, c, d}, prefix_len}} <- decode_lpm_ipv4_key(key_bin) do
      {:ok, "#{a}.#{b}.#{c}.#{d}/#{prefix_len}"}
    end
  end

  @doc """
  Inserts or updates a CIDR entry in an IPv4 `BPF_MAP_TYPE_LPM_TRIE` map.
  """
  def put_cidr(object, map_name, cidr, val_bin, flags \\ :any)
      when is_binary(map_name) and is_binary(val_bin) do
    with {:ok, key_bin} <- encode_cidr_strict(cidr) do
      update(object, map_name, key_bin, val_bin, flags)
    end
  end

  @doc """
  Looks up a CIDR or bare IPv4 address (interpreted as `/32`) in an IPv4
  `BPF_MAP_TYPE_LPM_TRIE` map.
  """
  def lookup_cidr(object, map_name, cidr_or_ip) when is_binary(map_name) do
    with {:ok, key_bin} <- encode_cidr_or_ipv4(cidr_or_ip) do
      lookup(object, map_name, key_bin)
    end
  end

  @doc """
  Deletes a CIDR prefix from an IPv4 `BPF_MAP_TYPE_LPM_TRIE` map.
  """
  def delete_cidr(object, map_name, cidr) when is_binary(map_name) do
    with {:ok, key_bin} <- encode_cidr_strict(cidr) do
      delete(object, map_name, key_bin)
    end
  end

  @doc """
  Encodes an exact domain (`"evil.example.com"`) or wildcard domain
  (`"*.blocked.org"`) into a 260-byte reversed-FQDN `BPF_MAP_TYPE_LPM_TRIE`
  key (`<<prefixlen::32-little, data::binary-size(256)>>`).

      # Exact domain: reversed + NUL, prefixlen = (len + 1) * 8
      key = Refract.Map.lpm_domain_key("evil.example.com")

      # Wildcard domain: reversed suffix + ".", prefixlen = len * 8
      wild = Refract.Map.lpm_domain_key("*.blocked.org")

  Raises `ArgumentError` on invalid RFC 1035 domain syntax or length > 253 bytes.
  """
  @spec lpm_domain_key(String.t()) :: <<_::2080>>
  def lpm_domain_key(domain) do
    case encode_lpm_domain_key(domain) do
      {:ok, key_bin} ->
        key_bin

      {:error, reason} ->
        raise ArgumentError, "invalid LPM domain #{inspect(domain)}: #{inspect(reason)}"
    end
  end

  @doc """
  Validates, lowercases, and encodes an exact or wildcard (`"*.suffix"`) FQDN
  into a 260-byte reversed-FQDN `LPM_TRIE` key binary.

      {:ok, key_bin} = Refract.Map.encode_lpm_domain_key("Evil.Example.COM")
      {:ok, wild_bin} = Refract.Map.encode_lpm_domain_key("*.blocked.org")
  """
  @spec encode_lpm_domain_key(term()) :: {:ok, <<_::2080>>} | {:error, term()}
  def encode_lpm_domain_key(domain) when is_binary(domain) do
    with {:ok, cleaned} <- strip_optional_trailing_dot(domain),
         {:ok, lowered} <- ascii_downcase_domain(cleaned) do
      case lowered do
        "*." <> suffix ->
          with :ok <- validate_fqdn_labels(suffix, 251) do
            rev = String.reverse(suffix) <> "."
            len = byte_size(rev)
            prefixlen = len * 8
            pad = :binary.copy(<<0>>, 256 - len)
            {:ok, <<prefixlen::little-unsigned-32, rev::binary, pad::binary>>}
          end

        exact ->
          with :ok <- validate_fqdn_labels(exact, 253) do
            rev = String.reverse(exact)
            len = byte_size(rev)
            prefixlen = (len + 1) * 8
            pad = :binary.copy(<<0>>, 256 - len)
            {:ok, <<prefixlen::little-unsigned-32, rev::binary, pad::binary>>}
          end
      end
    end
  end

  def encode_lpm_domain_key(other), do: {:error, {:invalid_domain, other}}

  @doc """
  Decodes a 260-byte reversed-FQDN `LPM_TRIE` key back to its canonical
  lowercase domain (`"evil.example.com"`) or wildcard (`"*.blocked.org"`).

      {:ok, "*.blocked.org"} = Refract.Map.decode_lpm_domain_key(wild_key)
  """
  @spec decode_lpm_domain_key(term()) :: {:ok, String.t()} | {:error, :invalid_lpm_domain_key}
  def decode_lpm_domain_key(<<prefixlen::little-unsigned-32, data::binary-size(256)>>)
      when rem(prefixlen, 8) == 0 and prefixlen >= 16 and prefixlen <= 254 * 8 do
    nbytes = div(prefixlen, 8)
    slice = binary_part(data, 0, nbytes)
    prefix = binary_part(slice, 0, nbytes - 1)
    last = :binary.at(slice, nbytes - 1)

    cond do
      :binary.match(prefix, <<0>>) != :nomatch ->
        {:error, :invalid_lpm_domain_key}

      last == 0 ->
        {:ok, String.reverse(prefix)}

      last == ?. ->
        {:ok, "*." <> String.reverse(prefix)}

      true ->
        {:error, :invalid_lpm_domain_key}
    end
  end

  def decode_lpm_domain_key(_), do: {:error, :invalid_lpm_domain_key}

  @doc """
  Inserts or updates an exact or wildcard domain entry in a reversed-FQDN
  `BPF_MAP_TYPE_LPM_TRIE` map (`type: :lpm_domain`).

      :ok = Refract.Map.put_domain(obj, "blocked_domains", "evil.example.com")
      :ok = Refract.Map.put_domain(obj, "blocked_domains", "*.blocked.org")
  """
  def put_domain(object, map_name, domain, val \\ <<1::little-unsigned-32>>, flags \\ :any)
      when is_binary(map_name) do
    with {:ok, key_bin} <- encode_lpm_domain_key(domain),
         {:ok, val_bin} <- encode_domain_val(val) do
      update(object, map_name, key_bin, val_bin, flags)
    end
  end

  @doc """
  Deletes an exact or wildcard domain entry from a reversed-FQDN
  `BPF_MAP_TYPE_LPM_TRIE` map.

      :ok = Refract.Map.delete_domain(obj, "blocked_domains", "*.blocked.org")
  """
  def delete_domain(object, map_name, domain) when is_binary(map_name) do
    with {:ok, key_bin} <- encode_lpm_domain_key(domain) do
      delete(object, map_name, key_bin)
    end
  end

  @doc """
  Dumps entries from a pinned map handle via `bpf_map_lookup_batch`.
  """
  def dump(pinned_map), do: dump(pinned_map, [])

  @doc """
  Dumps entries from a loaded map (`dump(object, map_name)`) or from a pinned
  map handle with options (`dump(pinned_map, opts)`).
  """
  def dump(object, map_name) when is_binary(map_name) do
    dump(object, map_name, [])
  end

  def dump(pinned_map, opts) when is_list(opts) do
    batch_size = validate_batch_size!(Keyword.get(opts, :batch_size, @default_dump_batch_size))

    case Keyword.fetch(opts, :max_entries) do
      {:ok, max_entries} ->
        limit = validate_max_entries!(max_entries)

        if limit == 0 do
          {:ok, []}
        else
          Native.pinned_map_lookup_batch(pinned_map, batch_size, limit)
        end

      :error ->
        with {:ok, %{max_entries: max_entries}} <- info(pinned_map) do
          if max_entries == 0 do
            {:ok, []}
          else
            Native.pinned_map_lookup_batch(pinned_map, batch_size, max_entries)
          end
        end
    end
  end

  @doc """
  Dumps all `{key, value}` entries from a loaded map by paginating through
  `lookup_batch`, respecting `max_entries` from `info/2` unless overridden via
  `opts`.

  Options:
    * `:batch_size` - entries per kernel batch syscall (default `256`, `1..65_536`)
    * `:max_entries` - explicit entry cap (defaults to `info/2` `max_entries`)
  """
  def dump(object, map_name, opts) when is_binary(map_name) and is_list(opts) do
    batch_size = validate_batch_size!(Keyword.get(opts, :batch_size, @default_dump_batch_size))

    case Keyword.fetch(opts, :max_entries) do
      {:ok, max_entries} ->
        limit = validate_max_entries!(max_entries)

        if limit == 0 do
          {:ok, []}
        else
          lookup_batch(object, map_name, batch_size, limit)
        end

      :error ->
        with {:ok, %{max_entries: max_entries}} <- info(object, map_name) do
          if max_entries == 0 do
            {:ok, []}
          else
            lookup_batch(object, map_name, batch_size, max_entries)
          end
        end
    end
  end

  @doc """
  Counts the currently populated entries in a pinned map handle.
  """
  def count_entries(pinned_map) do
    with {:ok, entries} <- dump(pinned_map) do
      {:ok, length(entries)}
    end
  end

  @doc """
  Counts the currently populated entries in a loaded map via `dump/2`.
  """
  def count_entries(object, map_name) when is_binary(map_name) do
    with {:ok, entries} <- dump(object, map_name) do
      {:ok, length(entries)}
    end
  end

  @doc """
  Computes `{:ok, %{entries: count, max_entries: max, fill_ratio: float}}` for
  a pinned map handle.
  """
  def fill_ratio(pinned_map) do
    with {:ok, %{max_entries: max_entries}} <- info(pinned_map),
         {:ok, entries} <- dump(pinned_map, max_entries: max_entries) do
      {:ok, compute_fill_ratio(length(entries), max_entries)}
    end
  end

  @doc """
  Computes `{:ok, %{entries: count, max_entries: max, fill_ratio: float}}` for
  a loaded map by combining `info/2` (`max_entries`) with `dump/3`.
  """
  def fill_ratio(object, map_name) when is_binary(map_name) do
    with {:ok, %{max_entries: max_entries}} <- info(object, map_name),
         {:ok, entries} <- dump(object, map_name, max_entries: max_entries) do
      {:ok, compute_fill_ratio(length(entries), max_entries)}
    end
  end

  @doc """
  Computes a fill-ratio summary map from an entry count and `max_entries`.
  """
  @spec compute_fill_ratio(non_neg_integer(), non_neg_integer()) :: %{
          entries: non_neg_integer(),
          max_entries: non_neg_integer(),
          fill_ratio: float()
        }
  def compute_fill_ratio(entries, max_entries)
      when is_integer(entries) and entries >= 0 and is_integer(max_entries) and max_entries >= 0 do
    ratio = if max_entries == 0, do: 0.0, else: entries / max_entries
    %{entries: entries, max_entries: max_entries, fill_ratio: ratio}
  end

  defp encode_cidr_strict(cidr) when is_binary(cidr) do
    with {:ok, {{a, b, c, d}, prefix_len}} <- parse_cidr(cidr) do
      {:ok, <<prefix_len::little-unsigned-32, a::8, b::8, c::8, d::8>>}
    end
  end

  defp encode_cidr_strict({ip, prefix_len}) do
    encode_lpm_ipv4_tuple_or_str(ip, prefix_len)
  end

  defp encode_cidr_strict(_), do: {:error, :invalid_cidr}

  defp encode_cidr_or_ipv4({a, b, c, d})
       when a in 0..255 and b in 0..255 and c in 0..255 and d in 0..255 do
    {:ok, <<32::little-unsigned-32, a::8, b::8, c::8, d::8>>}
  end

  defp encode_cidr_or_ipv4(cidr_or_ip) when is_binary(cidr_or_ip) do
    if String.contains?(cidr_or_ip, "/") do
      encode_cidr_strict(cidr_or_ip)
    else
      with {:ok, {a, b, c, d}} <- parse_ipv4_strict(cidr_or_ip) do
        {:ok, <<32::little-unsigned-32, a::8, b::8, c::8, d::8>>}
      end
    end
  end

  defp encode_cidr_or_ipv4({ip, prefix_len}) do
    encode_lpm_ipv4_tuple_or_str(ip, prefix_len)
  end

  defp encode_cidr_or_ipv4(_), do: {:error, :invalid_cidr}

  defp encode_lpm_ipv4_tuple_or_str({a, b, c, d}, prefix_len)
       when a in 0..255 and b in 0..255 and c in 0..255 and d in 0..255 and
              is_integer(prefix_len) and prefix_len in 0..32 do
    {ma, mb, mc, md} = mask_ipv4({a, b, c, d}, prefix_len)
    {:ok, <<prefix_len::little-unsigned-32, ma::8, mb::8, mc::8, md::8>>}
  end

  defp encode_lpm_ipv4_tuple_or_str(ip_str, prefix_len)
       when is_binary(ip_str) and is_integer(prefix_len) and prefix_len in 0..32 do
    with {:ok, ip} <- parse_ipv4_strict(ip_str) do
      {ma, mb, mc, md} = mask_ipv4(ip, prefix_len)
      {:ok, <<prefix_len::little-unsigned-32, ma::8, mb::8, mc::8, md::8>>}
    end
  end

  defp encode_lpm_ipv4_tuple_or_str(_, _), do: {:error, :invalid_cidr}

  defp parse_ipv4_strict(ip_str) when is_binary(ip_str) do
    if ip_str == "" or String.contains?(ip_str, <<0>>) do
      {:error, :invalid_cidr}
    else
      case :inet.parse_ipv4strict_address(String.to_charlist(ip_str)) do
        {:ok, {a, b, c, d}} -> {:ok, {a, b, c, d}}
        {:error, _} -> {:error, :invalid_cidr}
      end
    end
  end

  defp parse_prefix_len(prefix_str) when is_binary(prefix_str) do
    if Regex.match?(~r/\A(?:0|[1-9]\d?)\z/, prefix_str) do
      val = String.to_integer(prefix_str)
      if val in 0..32, do: {:ok, val}, else: {:error, :invalid_cidr}
    else
      {:error, :invalid_cidr}
    end
  end

  defp mask_ipv4({a, b, c, d}, prefix_len) do
    ip32 = a <<< 24 ||| b <<< 16 ||| c <<< 8 ||| d

    mask =
      case prefix_len do
        0 -> 0
        32 -> 0xFFFF_FFFF
        n -> 0xFFFF_FFFF <<< (32 - n) &&& 0xFFFF_FFFF
      end

    masked = ip32 &&& mask
    {masked >>> 24 &&& 0xFF, masked >>> 16 &&& 0xFF, masked >>> 8 &&& 0xFF, masked &&& 0xFF}
  end

  defp validate_batch_size!(n) when is_integer(n) and n > 0 and n <= @max_dump_batch_size, do: n

  defp validate_batch_size!(other) do
    raise ArgumentError,
          "invalid :batch_size (expected 1..#{@max_dump_batch_size}): #{inspect(other)}"
  end

  defp validate_max_entries!(n) when is_integer(n) and n >= 0, do: n

  defp validate_max_entries!(other) do
    raise ArgumentError, "invalid :max_entries (expected non-negative integer): #{inspect(other)}"
  end

  defp normalize_flags(:any), do: 0
  defp normalize_flags(:noexist), do: 1
  defp normalize_flags(:exist), do: 2
  defp normalize_flags(flags) when is_integer(flags) and flags >= 0, do: flags

  defp encode_domain_val(bin) when is_binary(bin), do: {:ok, bin}

  defp encode_domain_val(v) when is_integer(v) and v >= 0 and v <= 0xFFFF_FFFF,
    do: {:ok, <<v::little-unsigned-32>>}

  defp encode_domain_val(other), do: {:error, {:invalid_domain_value, other}}

  defp strip_optional_trailing_dot(str) do
    trimmed =
      if String.ends_with?(str, ".") do
        binary_part(str, 0, byte_size(str) - 1)
      else
        str
      end

    if byte_size(trimmed) == 0 do
      {:error, :empty_domain}
    else
      {:ok, trimmed}
    end
  end

  defp ascii_downcase_domain(str) do
    do_ascii_downcase(str, [])
  end

  defp do_ascii_downcase(<<>>, acc), do: {:ok, acc |> Enum.reverse() |> IO.iodata_to_binary()}

  defp do_ascii_downcase(<<c, rest::binary>>, acc) when c in ?A..?Z do
    do_ascii_downcase(rest, [c + 32 | acc])
  end

  defp do_ascii_downcase(<<c, rest::binary>>, acc)
       when c in ?a..?z or c in ?0..?9 or c in [?., ?-, ?_, ?*] do
    do_ascii_downcase(rest, [c | acc])
  end

  defp do_ascii_downcase(_other, _acc), do: {:error, :invalid_domain_character}

  defp validate_fqdn_labels(domain, max_len) do
    len = byte_size(domain)

    cond do
      len == 0 ->
        {:error, :empty_domain}

      len > max_len ->
        {:error, {:domain_too_long, len, max_len}}

      String.contains?(domain, "*") ->
        {:error, :invalid_wildcard_position}

      true ->
        labels = String.split(domain, ".")

        if Enum.all?(labels, &valid_dns_label?/1) do
          :ok
        else
          {:error, {:invalid_domain_label, domain}}
        end
    end
  end

  defp valid_dns_label?(label) do
    len = byte_size(label)

    len >= 1 and len <= 63 and
      not String.starts_with?(label, "-") and
      not String.ends_with?(label, "-")
  end
end
