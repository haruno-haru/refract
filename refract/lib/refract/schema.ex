defmodule Refract.Schema do
  @moduledoc """
  Single-source-of-truth schema compilation, packed binary codecs, endianness
  conversion, and map geometry compatibility checks for eBPF maps, events, and
  global variables.

      schema = Refract.Schema.compile!(enabled: :bool, comm: {:string, 16}, ports: {:array, :u16, 4})
      bin = Refract.Schema.encode!(schema, %{enabled: true, comm: "nginx", ports: [80, 443]})
      {:ok, %{enabled: true, comm: "nginx", ports: [80, 443, 0, 0]}} = Refract.Schema.decode(schema, bin)

  ## Supported Types

    * Boolean: `:bool` (1B: `true` <-> `<<1>>`, `false` <-> `<<0>>`)
    * Little-endian integers: `:u8`, `:u16`, `:u32`, `:u64`, `:i8`, `:i16`, `:i32`, `:i64`
    * Network big-endian integers: `:be16`, `:be32`, `:be64`
    * Network primitives: `:ipv4` (4B), `:ipv6` (16B), `:mac` (6B), `:lpm_ipv4` (8B)
    * Fixed NUL-terminated C strings: `{:string, n}` (`n >= 1`, max `n - 1` bytes)
    * Fixed byte arrays: `{:bytes, n}`
    * Fixed-length typed arrays: `{:array, elem_type, n}` (`n >= 1`)
    * Packed composite structs: `[field_a: type_a, field_b: type_b, ...]`
    * Packed tuple keys: `{type_0, type_1, ...}`
  """

  import Kernel, except: [byte_size: 1]
  import Bitwise

  defmodule MapSpec do
    @moduledoc """
    Compiled BPF map specification capturing kernel geometry, key/value
    schemas, and a deterministic SHA-256 layout fingerprint.
    """

    @type map_type ::
            :hash
            | :array
            | :prog_array
            | :perf_event_array
            | :percpu_hash
            | :percpu_array
            | :stack_trace
            | :lru_hash
            | :lru_percpu_hash
            | :lpm_trie
            | :ringbuf

    @type t :: %__MODULE__{
            name: String.t(),
            type: map_type(),
            key: Refract.Schema.t(),
            value: Refract.Schema.t(),
            max_entries: pos_integer(),
            flags: non_neg_integer(),
            fingerprint: <<_::256>>
          }

    @enforce_keys [:name, :type, :key, :value, :max_entries, :flags, :fingerprint]
    defstruct [:name, :type, :key, :value, :max_entries, :flags, :fingerprint]
  end

  @type endian :: :little | :big | :raw

  @type primitive_type ::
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
          | :ipv4
          | :ipv6
          | :mac
          | :lpm_ipv4
          | {:bytes, pos_integer()}
          | {:string, pos_integer()}

  @type spec ::
          :none
          | primitive_type()
          | {:array, spec(), pos_integer()}
          | [{atom(), spec()}]
          | tuple()

  @type field_info :: %{
          name: atom() | non_neg_integer(),
          type: spec(),
          offset: non_neg_integer(),
          size: non_neg_integer(),
          endian: endian()
        }

  @type t :: %__MODULE__{
          spec: spec(),
          kind: :primitive | :array | :struct | :tuple | :none,
          byte_size: non_neg_integer(),
          fields: [field_info()],
          fingerprint: <<_::256>>,
          children: %{optional(atom() | non_neg_integer()) => t()}
        }

  @enforce_keys [:spec, :kind, :byte_size, :fields, :fingerprint]
  defstruct [:spec, :kind, :byte_size, :fields, :fingerprint, children: %{}]

  @numeric_specs %{
    u8: {1, :little, 0, 0xFF, :unsigned},
    u16: {2, :little, 0, 0xFFFF, :unsigned},
    u32: {4, :little, 0, 0xFFFF_FFFF, :unsigned},
    u64: {8, :little, 0, 0xFFFF_FFFF_FFFF_FFFF, :unsigned},
    i8: {1, :little, -128, 127, :signed},
    i16: {2, :little, -32_768, 32_767, :signed},
    i32: {4, :little, -2_147_483_648, 2_147_483_647, :signed},
    i64: {8, :little, -9_223_372_036_854_775_808, 9_223_372_036_854_775_807, :signed},
    be16: {2, :big, 0, 0xFFFF, :unsigned},
    be32: {4, :big, 0, 0xFFFF_FFFF, :unsigned},
    be64: {8, :big, 0, 0xFFFF_FFFF_FFFF_FFFF, :unsigned}
  }

  @network_specs %{
    ipv4: {4, :big},
    ipv6: {16, :big},
    mac: {6, :raw},
    lpm_ipv4: {8, :raw}
  }

  @map_type_ids %{
    hash: 1,
    array: 2,
    prog_array: 3,
    perf_event_array: 4,
    percpu_hash: 5,
    percpu_array: 6,
    stack_trace: 7,
    lru_hash: 9,
    lru_percpu_hash: 10,
    lpm_trie: 11,
    ringbuf: 27
  }

  @percpu_map_types [:percpu_array, :percpu_hash, :lru_percpu_hash]
  @array_key_map_types [:array, :percpu_array, :prog_array, :perf_event_array, :stack_trace]

  # ==================== Compilation & Introspection ====================

  @doc """
  Compiles a schema specification into a `%Refract.Schema{}` struct.

  Returns `{:ok, schema}` on success or `{:error, reason}` if the spec is
  malformed. Passing an already-compiled `%Refract.Schema{}` returns it as-is.
  """
  @spec compile(t() | spec()) :: {:ok, t()} | {:error, term()}
  def compile(%__MODULE__{} = schema), do: {:ok, schema}

  def compile(:none) do
    {:ok,
     %__MODULE__{
       spec: :none,
       kind: :none,
       byte_size: 0,
       fields: [],
       fingerprint: hash_schema(:none, 0, []),
       children: %{}
     }}
  end

  def compile(:bool) do
    fields = [%{name: :value, type: :bool, offset: 0, size: 1, endian: :little}]

    {:ok,
     %__MODULE__{
       spec: :bool,
       kind: :primitive,
       byte_size: 1,
       fields: fields,
       fingerprint: hash_schema(:primitive, 1, fields),
       children: %{}
     }}
  end

  def compile(type) when is_atom(type) do
    cond do
      Map.has_key?(@numeric_specs, type) ->
        {size, endian, _min, _max, _sign} = Map.fetch!(@numeric_specs, type)
        fields = [%{name: :value, type: type, offset: 0, size: size, endian: endian}]

        {:ok,
         %__MODULE__{
           spec: type,
           kind: :primitive,
           byte_size: size,
           fields: fields,
           fingerprint: hash_schema(:primitive, size, fields),
           children: %{}
         }}

      Map.has_key?(@network_specs, type) ->
        {size, endian} = Map.fetch!(@network_specs, type)
        fields = [%{name: :value, type: type, offset: 0, size: size, endian: endian}]

        {:ok,
         %__MODULE__{
           spec: type,
           kind: :primitive,
           byte_size: size,
           fields: fields,
           fingerprint: hash_schema(:primitive, size, fields),
           children: %{}
         }}

      true ->
        {:error, {:unknown_type, type}}
    end
  end

  def compile({:bytes, n}) when is_integer(n) and n > 0 do
    spec = {:bytes, n}
    fields = [%{name: :value, type: spec, offset: 0, size: n, endian: :raw}]

    {:ok,
     %__MODULE__{
       spec: spec,
       kind: :primitive,
       byte_size: n,
       fields: fields,
       fingerprint: hash_schema(:primitive, n, fields),
       children: %{}
     }}
  end

  def compile({:bytes, n}) do
    {:error, {:invalid_bytes_length, n}}
  end

  def compile({:string, n}) when is_integer(n) and n > 0 do
    spec = {:string, n}
    fields = [%{name: :value, type: spec, offset: 0, size: n, endian: :raw}]

    {:ok,
     %__MODULE__{
       spec: spec,
       kind: :primitive,
       byte_size: n,
       fields: fields,
       fingerprint: hash_schema(:primitive, n, fields),
       children: %{}
     }}
  end

  def compile({:string, n}) do
    {:error, {:invalid_string_length, n}}
  end

  def compile({:array, :none, _n}) do
    {:error, {:invalid_array_element, :none}}
  end

  def compile({:array, elem_type, n}) when is_integer(n) and n > 0 do
    case compile(elem_type) do
      {:ok, elem_schema} ->
        spec = {:array, elem_schema.spec, n}
        total_size = elem_schema.byte_size * n

        fields = [
          %{
            name: :elem,
            type: elem_schema.spec,
            offset: 0,
            size: elem_schema.byte_size,
            endian: field_endian(elem_schema)
          }
        ]

        {:ok,
         %__MODULE__{
           spec: spec,
           kind: :array,
           byte_size: total_size,
           fields: fields,
           fingerprint:
             hash_schema(:array, total_size, [
               %{name: :array, type: spec, offset: 0, size: total_size, endian: :raw}
             ]),
           children: %{elem: elem_schema}
         }}

      {:error, reason} ->
        {:error, {:invalid_array_element, reason}}
    end
  end

  def compile({:array, _elem_type, n}) do
    {:error, {:invalid_array_length, n}}
  end

  def compile([]) do
    {:error, :empty_struct_schema}
  end

  def compile(fields_kw) when is_list(fields_kw) do
    compile_struct_fields(fields_kw, 0, [], %{}, %{})
  end

  def compile({}) do
    {:error, :empty_tuple_schema}
  end

  def compile(tuple_spec) when is_tuple(tuple_spec) do
    elements = Tuple.to_list(tuple_spec)
    compile_tuple_elements(elements, 0, 0, [], %{})
  end

  def compile(other) do
    {:error, {:invalid_schema_spec, other}}
  end

  @doc """
  Compiles a schema specification, raising `ArgumentError` if invalid.
  """
  @spec compile!(t() | spec()) :: t()
  def compile!(spec) do
    case compile(spec) do
      {:ok, schema} ->
        schema

      {:error, reason} ->
        raise ArgumentError, "invalid Refract.Schema spec #{inspect(spec)}: #{inspect(reason)}"
    end
  end

  @doc """
  Returns the exact packed byte size (with zero padding bytes) of a compiled
  schema or raw schema specification.
  """
  @spec byte_size(t() | spec()) :: non_neg_integer()
  def byte_size(%__MODULE__{byte_size: size}), do: size
  def byte_size(spec), do: compile!(spec).byte_size

  @doc """
  Returns `{:ok, field_info}` containing exact byte `:offset`, `:size`,
  `:type`, `:endian`, and `:name` for compiler IR code generation.

  `field_name` may be a struct field atom, a tuple element index (0-based), or
  a list path `[outer_field, inner_field, ...]` into nested composite schemas.
  """
  @spec field_offset(t() | spec(), atom() | non_neg_integer() | [atom() | non_neg_integer()]) ::
          {:ok, field_info()} | {:error, {:unknown_field, term()}}
  def field_offset(schema_or_spec, field_name) do
    schema = compile!(schema_or_spec)
    do_field_offset(schema, field_name, 0)
  end

  @doc """
  Same as `field_offset/2`, raising `ArgumentError` if the field does not exist.
  """
  @spec field_offset!(t() | spec(), atom() | non_neg_integer() | [atom() | non_neg_integer()]) ::
          field_info()
  def field_offset!(schema_or_spec, field_name) do
    case field_offset(schema_or_spec, field_name) do
      {:ok, info} ->
        info

      {:error, reason} ->
        raise ArgumentError, "field lookup failed: #{inspect(reason)}"
    end
  end

  @doc """
  Returns `true` if `type` is one of the numeric integer primitive types.
  """
  @spec numeric_type?(term()) :: boolean()
  def numeric_type?(type) when is_atom(type), do: Map.has_key?(@numeric_specs, type)
  def numeric_type?(_other), do: false

  @doc """
  Returns `{min, max}` inclusive integer bounds for a numeric primitive type.
  """
  @spec numeric_bounds(atom()) :: {:ok, {integer(), integer()}} | :error
  def numeric_bounds(type) when is_atom(type) do
    case Map.fetch(@numeric_specs, type) do
      {:ok, {_size, _endian, min_v, max_v, _sign}} -> {:ok, {min_v, max_v}}
      :error -> :error
    end
  end

  def numeric_bounds(_other), do: :error

  @doc """
  Returns `true` if `map_type` is a per-CPU kernel BPF map type.
  """
  @spec percpu_map_type?(atom()) :: boolean()
  def percpu_map_type?(type), do: type in @percpu_map_types

  @doc """
  Maps a symbolic BPF map type atom to its `<linux/bpf.h>` integer type ID.
  """
  @spec map_type_id(atom()) :: {:ok, pos_integer()} | :error
  def map_type_id(type) when is_atom(type), do: Map.fetch(@map_type_ids, type)
  def map_type_id(_other), do: :error

  # ==================== Encoding & Decoding ====================

  @doc """
  Encodes an Elixir value into an exact-size packed binary according to
  `schema_or_spec`.

  Options:
    * `:defaults` - when `true`, omitted numeric fields in struct schemas
      default to `0` (default `false`)
    * `:pad` - when `true`, `{:bytes, n}` inputs shorter than `n` bytes are
      right-padded with zero bytes (default `false`)
  """
  @spec encode(t() | spec(), term(), keyword()) :: {:ok, binary()} | {:error, term()}
  def encode(schema_or_spec, value, opts \\ []) when is_list(opts) do
    with {:ok, schema} <- compile(schema_or_spec) do
      do_encode(schema, value, opts)
    end
  end

  @doc """
  Same as `encode/3`, raising `ArgumentError` on error.
  """
  @spec encode!(t() | spec(), term(), keyword()) :: binary()
  def encode!(schema_or_spec, value, opts \\ []) when is_list(opts) do
    case encode(schema_or_spec, value, opts) do
      {:ok, bin} ->
        bin

      {:error, reason} ->
        raise ArgumentError, "failed to encode value for schema: #{inspect(reason)}"
    end
  end

  @doc """
  Decodes an exact-size packed binary into its Elixir representation according
  to `schema_or_spec`.
  """
  @spec decode(t() | spec(), binary()) :: {:ok, term()} | {:error, term()}
  def decode(schema_or_spec, binary) do
    with {:ok, schema} <- compile(schema_or_spec) do
      if is_binary(binary) do
        actual = Kernel.byte_size(binary)

        if actual == schema.byte_size do
          do_decode(schema, binary)
        else
          {:error, {:invalid_byte_size, %{expected: schema.byte_size, actual: actual}}}
        end
      else
        {:error, {:invalid_binary, binary}}
      end
    end
  end

  @doc """
  Same as `decode/2`, raising `ArgumentError` on error.
  """
  @spec decode!(t() | spec(), binary()) :: term()
  def decode!(schema_or_spec, binary) do
    case decode(schema_or_spec, binary) do
      {:ok, decoded} ->
        decoded

      {:error, reason} ->
        raise ArgumentError, "failed to decode binary for schema: #{inspect(reason)}"
    end
  end

  # ==================== Network Formatting Helpers ====================

  @doc """
  Formats an IPv4 4-tuple, 4-byte binary, or 32-bit unsigned integer as a
  canonical dotted-quad string (for example `"1.2.3.4"`).
  """
  @spec format_ipv4({byte(), byte(), byte(), byte()} | <<_::32>> | non_neg_integer()) ::
          String.t()
  def format_ipv4({a, b, c, d})
      when is_integer(a) and a in 0..255 and is_integer(b) and b in 0..255 and
             is_integer(c) and c in 0..255 and is_integer(d) and d in 0..255 do
    "#{a}.#{b}.#{c}.#{d}"
  end

  def format_ipv4(<<a, b, c, d>>), do: "#{a}.#{b}.#{c}.#{d}"

  def format_ipv4(n) when is_integer(n) and n >= 0 and n <= 0xFFFF_FFFF do
    <<a, b, c, d>> = <<n::big-unsigned-32>>
    "#{a}.#{b}.#{c}.#{d}"
  end

  def format_ipv4(other) do
    raise ArgumentError, "invalid IPv4 address: #{inspect(other)}"
  end

  @doc """
  Formats an IPv6 8-tuple or 16-byte binary as a canonical RFC 5952 string.
  """
  @spec format_ipv6(tuple() | <<_::128>>) :: String.t()
  def format_ipv6({a, b, c, d, e, f, g, h} = addr)
      when is_integer(a) and a in 0..0xFFFF and is_integer(b) and b in 0..0xFFFF and
             is_integer(c) and c in 0..0xFFFF and is_integer(d) and d in 0..0xFFFF and
             is_integer(e) and e in 0..0xFFFF and is_integer(f) and f in 0..0xFFFF and
             is_integer(g) and g in 0..0xFFFF and is_integer(h) and h in 0..0xFFFF do
    addr |> :inet.ntoa() |> List.to_string()
  end

  def format_ipv6(
        <<a::big-unsigned-16, b::big-unsigned-16, c::big-unsigned-16, d::big-unsigned-16,
          e::big-unsigned-16, f::big-unsigned-16, g::big-unsigned-16, h::big-unsigned-16>>
      ) do
    format_ipv6({a, b, c, d, e, f, g, h})
  end

  def format_ipv6(other) do
    raise ArgumentError, "invalid IPv6 address: #{inspect(other)}"
  end

  @doc """
  Formats a 6-tuple or 6-byte binary MAC address as lowercase colon-separated
  hex (for example `"aa:bb:cc:dd:ee:ff"`).
  """
  @spec format_mac(tuple() | <<_::48>>) :: String.t()
  def format_mac({a, b, c, d, e, f})
      when is_integer(a) and a in 0..255 and is_integer(b) and b in 0..255 and
             is_integer(c) and c in 0..255 and is_integer(d) and d in 0..255 and
             is_integer(e) and e in 0..255 and is_integer(f) and f in 0..255 do
    [a, b, c, d, e, f]
    |> Enum.map_join(":", &hex_byte/1)
  end

  def format_mac(<<a, b, c, d, e, f>>), do: format_mac({a, b, c, d, e, f})

  def format_mac(other) do
    raise ArgumentError, "invalid MAC address: #{inspect(other)}"
  end

  @doc """
  Formats a decoded `:lpm_ipv4` tuple `{{a, b, c, d}, prefixlen}` as a CIDR
  string (for example `"10.0.0.0/8"`).
  """
  @spec format_lpm_ipv4({{byte(), byte(), byte(), byte()}, 0..32}) :: String.t()
  def format_lpm_ipv4({ip, prefixlen})
      when is_integer(prefixlen) and prefixlen in 0..32 do
    "#{format_ipv4(ip)}/#{prefixlen}"
  end

  def format_lpm_ipv4(other) do
    raise ArgumentError, "invalid LPM IPv4 prefix: #{inspect(other)}"
  end

  # ==================== Map Specifications & Diffing ====================

  @doc """
  Builds a validated `%Refract.Schema.MapSpec{}` with compiled key/value schemas
  and a deterministic SHA-256 fingerprint.

  Options:
    * `:key` - key schema spec or `%Refract.Schema{}` (omitted or `:none` for `:ringbuf`;
      defaults to `:u32` for `:array`, `:percpu_array`, `:prog_array`, `:perf_event_array`)
    * `:value` - value schema spec or `%Refract.Schema{}` (omitted or `:none` for `:ringbuf`;
      defaults to `:u32` for `:prog_array` and `:perf_event_array`)
    * `:max_entries` - positive integer entry count (required; for `:ringbuf`, must be a
      power-of-two byte size)
    * `:flags` - non-negative integer `map_flags` bitmask (default `0`)
  """
  @spec map_spec(String.t() | atom(), MapSpec.map_type(), keyword()) :: MapSpec.t()
  def map_spec(name, type, opts \\ []) when is_list(opts) do
    name_str = normalize_map_name!(name)
    validate_map_type!(type)

    max_entries = Keyword.get(opts, :max_entries)
    flags = Keyword.get(opts, :flags, 0)

    unless is_integer(flags) and flags >= 0 and flags <= 0xFFFF_FFFF do
      raise ArgumentError,
            "invalid flags for map #{inspect(name_str)}: expected u32 integer, got #{inspect(flags)}"
    end

    {key_schema, value_schema} =
      case type do
        :ringbuf ->
          validate_ringbuf_spec!(name_str, max_entries, opts)
          {compile!(:none), compile!(:none)}

        _non_ringbuf ->
          unless is_integer(max_entries) and max_entries > 0 do
            raise ArgumentError,
                  "invalid max_entries for map #{inspect(name_str)}: expected positive integer, got #{inspect(max_entries)}"
          end

          {key_spec, val_spec} = resolve_map_kv_specs!(name_str, type, opts)
          key_s = compile!(key_spec)
          val_s = compile!(val_spec)
          validate_map_kv_sizes!(name_str, type, key_s, val_s)
          {key_s, val_s}
      end

    fp = hash_map_spec(name_str, type, max_entries, flags, key_schema, value_schema)

    %MapSpec{
      name: name_str,
      type: type,
      key: key_schema,
      value: value_schema,
      max_entries: max_entries,
      flags: flags,
      fingerprint: fp
    }
  end

  @doc """
  Checks the exact Linux kernel immutability contract for `bpf_map__reuse_fd`:
  `type`, `key_size`, `value_size`, `max_entries`, and `flags` must all match.
  """
  @spec compatible_for_reuse?(MapSpec.t(), MapSpec.t()) :: boolean()
  def compatible_for_reuse?(%MapSpec{} = old_spec, %MapSpec{} = new_spec) do
    old_spec.type == new_spec.type and
      old_spec.key.byte_size == new_spec.key.byte_size and
      old_spec.value.byte_size == new_spec.value.byte_size and
      old_spec.max_entries == new_spec.max_entries and
      old_spec.flags == new_spec.flags
  end

  @doc """
  Computes a structured diff between two `%Refract.Schema.MapSpec{}` definitions.

  Returns `:identical` when map type, capacity, flags, and both key and value
  schema fingerprints match; otherwise returns `{:changed, diff_map}` detailing
  exact differences (`:type`, `:max_entries`, `:flags`, `:key_size`,
  `:value_size`, `:key`, `:value`).
  """
  @spec diff(MapSpec.t(), MapSpec.t()) :: :identical | {:changed, map()}
  def diff(%MapSpec{} = old_spec, %MapSpec{} = new_spec) do
    changes = %{}

    changes =
      if old_spec.type != new_spec.type do
        Map.put(changes, :type, {old_spec.type, new_spec.type})
      else
        changes
      end

    changes =
      if old_spec.max_entries != new_spec.max_entries do
        Map.put(changes, :max_entries, {old_spec.max_entries, new_spec.max_entries})
      else
        changes
      end

    changes =
      if old_spec.flags != new_spec.flags do
        Map.put(changes, :flags, {old_spec.flags, new_spec.flags})
      else
        changes
      end

    changes =
      if old_spec.key.byte_size != new_spec.key.byte_size do
        Map.put(changes, :key_size, {old_spec.key.byte_size, new_spec.key.byte_size})
      else
        changes
      end

    changes =
      if old_spec.value.byte_size != new_spec.value.byte_size do
        Map.put(changes, :value_size, {old_spec.value.byte_size, new_spec.value.byte_size})
      else
        changes
      end

    changes =
      if old_spec.key.fingerprint != new_spec.key.fingerprint do
        Map.put(changes, :key, diff_schema(old_spec.key, new_spec.key))
      else
        changes
      end

    changes =
      if old_spec.value.fingerprint != new_spec.value.fingerprint do
        Map.put(changes, :value, diff_schema(old_spec.value, new_spec.value))
      else
        changes
      end

    if map_size(changes) == 0 do
      :identical
    else
      {:changed, changes}
    end
  end

  # ==================== Internal Compilation Helpers ====================

  defp compile_struct_fields([], total_size, acc_fields, children, _seen) do
    fields = Enum.reverse(acc_fields)
    spec = Enum.map(fields, fn f -> {f.name, f.type} end)

    {:ok,
     %__MODULE__{
       spec: spec,
       kind: :struct,
       byte_size: total_size,
       fields: fields,
       fingerprint: hash_schema(:struct, total_size, fields),
       children: children
     }}
  end

  defp compile_struct_fields([{name, field_spec} | rest], offset, acc_fields, children, seen)
       when is_atom(name) do
    cond do
      name == nil ->
        {:error, {:invalid_field_name, nil}}

      Map.has_key?(seen, name) ->
        {:error, {:duplicate_field_name, name}}

      field_spec == :none ->
        {:error, {:invalid_field_type, name, :none}}

      true ->
        case compile(field_spec) do
          {:ok, child} ->
            endian = field_endian(child)

            entry = %{
              name: name,
              type: child.spec,
              offset: offset,
              size: child.byte_size,
              endian: endian
            }

            compile_struct_fields(
              rest,
              offset + child.byte_size,
              [entry | acc_fields],
              Map.put(children, name, child),
              Map.put(seen, name, true)
            )

          {:error, reason} ->
            {:error, {:invalid_field, name, reason}}
        end
    end
  end

  defp compile_struct_fields([bad | _rest], _offset, _acc_fields, _children, _seen) do
    {:error, {:invalid_struct_field, bad}}
  end

  defp compile_tuple_elements([], _idx, total_size, acc_fields, children) do
    fields = Enum.reverse(acc_fields)
    spec = fields |> Enum.map(& &1.type) |> List.to_tuple()

    {:ok,
     %__MODULE__{
       spec: spec,
       kind: :tuple,
       byte_size: total_size,
       fields: fields,
       fingerprint: hash_schema(:tuple, total_size, fields),
       children: children
     }}
  end

  defp compile_tuple_elements([:none | _rest], idx, _offset, _acc_fields, _children) do
    {:error, {:invalid_tuple_element, idx, :none}}
  end

  defp compile_tuple_elements([elem_spec | rest], idx, offset, acc_fields, children) do
    case compile(elem_spec) do
      {:ok, child} ->
        endian = field_endian(child)

        entry = %{
          name: idx,
          type: child.spec,
          offset: offset,
          size: child.byte_size,
          endian: endian
        }

        compile_tuple_elements(
          rest,
          idx + 1,
          offset + child.byte_size,
          [entry | acc_fields],
          Map.put(children, idx, child)
        )

      {:error, reason} ->
        {:error, {:invalid_tuple_element, idx, reason}}
    end
  end

  defp field_endian(%__MODULE__{kind: :primitive, fields: [%{endian: endian}]}), do: endian
  defp field_endian(%__MODULE__{}), do: :raw

  defp do_field_offset(
         %__MODULE__{kind: :array, spec: {:array, elem_spec, n}, children: %{elem: elem}},
         [idx | tail],
         base_off
       )
       when is_integer(idx) and idx >= 0 and idx < n do
    off = base_off + idx * elem.byte_size

    if tail == [] do
      {:ok,
       %{
         name: idx,
         type: elem_spec,
         offset: off,
         size: elem.byte_size,
         endian: field_endian(elem)
       }}
    else
      do_field_offset(elem, tail, off)
    end
  end

  defp do_field_offset(%__MODULE__{kind: :array}, [idx | _tail], _base_off) do
    {:error, {:unknown_field, idx}}
  end

  defp do_field_offset(
         %__MODULE__{kind: :array, spec: {:array, elem_spec, n}, children: %{elem: elem}},
         idx,
         base_off
       )
       when is_integer(idx) and idx >= 0 and idx < n do
    {:ok,
     %{
       name: idx,
       type: elem_spec,
       offset: base_off + idx * elem.byte_size,
       size: elem.byte_size,
       endian: field_endian(elem)
     }}
  end

  defp do_field_offset(%__MODULE__{kind: :array}, idx, _base_off) do
    {:error, {:unknown_field, idx}}
  end

  defp do_field_offset(%__MODULE__{fields: fields, children: children}, [head | tail], base_off) do
    case Enum.find(fields, fn f -> f.name == head end) do
      nil ->
        {:error, {:unknown_field, head}}

      field when tail == [] ->
        {:ok, %{field | offset: base_off + field.offset}}

      field ->
        case Map.fetch(children, head) do
          {:ok, child} -> do_field_offset(child, tail, base_off + field.offset)
          :error -> {:error, {:unknown_field, hd(tail)}}
        end
    end
  end

  defp do_field_offset(%__MODULE__{}, [], _base_off) do
    {:error, {:unknown_field, []}}
  end

  defp do_field_offset(%__MODULE__{fields: fields}, field_name, base_off) do
    case Enum.find(fields, fn f -> f.name == field_name end) do
      nil -> {:error, {:unknown_field, field_name}}
      field -> {:ok, %{field | offset: base_off + field.offset}}
    end
  end

  # ==================== Internal Encode Helpers ====================

  defp do_encode(%__MODULE__{kind: :none}, nil, _opts), do: {:ok, <<>>}
  defp do_encode(%__MODULE__{kind: :none}, <<>>, _opts), do: {:ok, <<>>}

  defp do_encode(%__MODULE__{kind: :none}, other, _opts),
    do: {:error, {:invalid_value, :none, other}}

  defp do_encode(%__MODULE__{kind: :primitive, spec: spec}, value, opts) do
    encode_primitive(spec, value, opts)
  end

  defp do_encode(
         %__MODULE__{kind: :array, spec: {:array, _elem_spec, n} = spec, children: %{elem: elem}},
         value,
         opts
       ) do
    cond do
      not is_list(value) ->
        {:error, {:invalid_array_value, spec, value}}

      length(value) > n ->
        {:error, {:array_too_long, length(value), n}}

      true ->
        value
        |> Enum.with_index()
        |> Enum.reduce_while({:ok, []}, fn {elem_val, idx}, {:ok, acc} ->
          case do_encode(elem, elem_val, opts) do
            {:ok, bin} ->
              {:cont, {:ok, [bin | acc]}}

            {:error, reason} ->
              {:halt, {:error, {:array_element_encode_error, idx, reason}}}
          end
        end)
        |> case do
          {:ok, bins} ->
            pad_slots = n - length(value)

            pad_bin =
              if pad_slots > 0, do: :binary.copy(<<0>>, pad_slots * elem.byte_size), else: <<>>

            {:ok, IO.iodata_to_binary([Enum.reverse(bins), pad_bin])}

          {:error, _} = err ->
            err
        end
    end
  end

  defp do_encode(%__MODULE__{kind: :struct, fields: fields, children: children}, value, opts) do
    with {:ok, map_val} <- normalize_struct_input(value),
         :ok <- validate_no_unknown_fields(map_val, fields) do
      use_defaults = Keyword.get(opts, :defaults, false)

      fields
      |> Enum.reduce_while({:ok, []}, fn field, {:ok, acc} ->
        child = Map.fetch!(children, field.name)

        case fetch_struct_field(map_val, field, child, use_defaults) do
          {:ok, field_val} ->
            case do_encode(child, field_val, opts) do
              {:ok, bin} -> {:cont, {:ok, [bin | acc]}}
              {:error, reason} -> {:halt, {:error, {:field_encode_error, field.name, reason}}}
            end

          {:error, _} = err ->
            {:halt, err}
        end
      end)
      |> case do
        {:ok, bins} -> {:ok, bins |> Enum.reverse() |> IO.iodata_to_binary()}
        {:error, _} = err -> err
      end
    end
  end

  defp do_encode(%__MODULE__{kind: :tuple, fields: fields, children: children}, value, opts) do
    expected_arity = length(fields)

    cond do
      not is_tuple(value) ->
        {:error, {:invalid_tuple_value, value}}

      tuple_size(value) != expected_arity ->
        {:error, {:invalid_tuple_arity, %{expected: expected_arity, actual: tuple_size(value)}}}

      true ->
        fields
        |> Enum.reduce_while({:ok, []}, fn field, {:ok, acc} ->
          child = Map.fetch!(children, field.name)
          elem_val = elem(value, field.name)

          case do_encode(child, elem_val, opts) do
            {:ok, bin} ->
              {:cont, {:ok, [bin | acc]}}

            {:error, reason} ->
              {:halt, {:error, {:tuple_element_encode_error, field.name, reason}}}
          end
        end)
        |> case do
          {:ok, bins} -> {:ok, bins |> Enum.reverse() |> IO.iodata_to_binary()}
          {:error, _} = err -> err
        end
    end
  end

  defp normalize_struct_input(value) when is_map(value), do: {:ok, value}

  defp normalize_struct_input(value) when is_list(value) do
    if Keyword.keyword?(value) do
      check_duplicate_kw_keys(value, %{}, %{})
    else
      {:error, {:invalid_struct_value, value}}
    end
  end

  defp normalize_struct_input(other), do: {:error, {:invalid_struct_value, other}}

  defp check_duplicate_kw_keys([], _seen, acc), do: {:ok, acc}

  defp check_duplicate_kw_keys([{k, v} | rest], seen, acc) do
    if Map.has_key?(seen, k) do
      {:error, {:duplicate_field, k}}
    else
      check_duplicate_kw_keys(rest, Map.put(seen, k, true), Map.put(acc, k, v))
    end
  end

  defp validate_no_unknown_fields(map_val, fields) do
    allowed = MapSet.new(fields, & &1.name)

    unknown =
      map_val
      |> Map.keys()
      |> Enum.reject(&MapSet.member?(allowed, &1))

    if unknown == [] do
      :ok
    else
      {:error, {:unknown_fields, Enum.sort(unknown)}}
    end
  end

  defp fetch_struct_field(map_val, field, child, use_defaults) do
    case Map.fetch(map_val, field.name) do
      {:ok, v} ->
        {:ok, v}

      :error ->
        if use_defaults and child.kind == :primitive and numeric_type?(child.spec) do
          {:ok, 0}
        else
          {:error, {:missing_field, field.name}}
        end
    end
  end

  defp encode_primitive(:bool, true, _opts), do: {:ok, <<1>>}
  defp encode_primitive(:bool, false, _opts), do: {:ok, <<0>>}
  defp encode_primitive(:bool, other, _opts), do: {:error, {:invalid_value, :bool, other}}

  defp encode_primitive(:u8, v, _opts), do: encode_int(:u8, v, 0, 0xFF, &<<&1::unsigned-8>>)

  defp encode_primitive(:u16, v, _opts),
    do: encode_int(:u16, v, 0, 0xFFFF, &<<&1::little-unsigned-16>>)

  defp encode_primitive(:u32, v, _opts),
    do: encode_int(:u32, v, 0, 0xFFFF_FFFF, &<<&1::little-unsigned-32>>)

  defp encode_primitive(:u64, v, _opts),
    do: encode_int(:u64, v, 0, 0xFFFF_FFFF_FFFF_FFFF, &<<&1::little-unsigned-64>>)

  defp encode_primitive(:i8, v, _opts), do: encode_int(:i8, v, -128, 127, &<<&1::signed-8>>)

  defp encode_primitive(:i16, v, _opts),
    do: encode_int(:i16, v, -32_768, 32_767, &<<&1::little-signed-16>>)

  defp encode_primitive(:i32, v, _opts),
    do: encode_int(:i32, v, -2_147_483_648, 2_147_483_647, &<<&1::little-signed-32>>)

  defp encode_primitive(:i64, v, _opts),
    do:
      encode_int(
        :i64,
        v,
        -9_223_372_036_854_775_808,
        9_223_372_036_854_775_807,
        &<<&1::little-signed-64>>
      )

  defp encode_primitive(:be16, v, _opts),
    do: encode_int(:be16, v, 0, 0xFFFF, &<<&1::big-unsigned-16>>)

  defp encode_primitive(:be32, v, _opts),
    do: encode_int(:be32, v, 0, 0xFFFF_FFFF, &<<&1::big-unsigned-32>>)

  defp encode_primitive(:be64, v, _opts),
    do: encode_int(:be64, v, 0, 0xFFFF_FFFF_FFFF_FFFF, &<<&1::big-unsigned-64>>)

  defp encode_primitive(:ipv4, value, _opts), do: encode_ipv4(value)
  defp encode_primitive(:ipv6, value, _opts), do: encode_ipv6(value)
  defp encode_primitive(:mac, value, _opts), do: encode_mac(value)
  defp encode_primitive(:lpm_ipv4, value, _opts), do: encode_lpm_ipv4(value)

  defp encode_primitive({:bytes, n}, value, opts) do
    if is_binary(value) do
      len = Kernel.byte_size(value)

      cond do
        len == n ->
          {:ok, value}

        len < n and Keyword.get(opts, :pad, false) ->
          {:ok, value <> :binary.copy(<<0>>, n - len)}

        true ->
          {:error, {:invalid_byte_length, %{expected: n, actual: len}}}
      end
    else
      {:error, {:invalid_value, {:bytes, n}, value}}
    end
  end

  defp encode_primitive({:string, n}, value, _opts) do
    if is_binary(value) do
      len = Kernel.byte_size(value)
      max_len = n - 1

      cond do
        :binary.match(value, <<0>>) != :nomatch ->
          {:error, :embedded_nul}

        len > max_len ->
          {:error, {:string_too_long, len, max_len}}

        true ->
          {:ok, value <> :binary.copy(<<0>>, n - len)}
      end
    else
      {:error, {:invalid_value, {:string, n}, value}}
    end
  end

  defp encode_int(_type, v, min_v, max_v, pack_fn)
       when is_integer(v) and v >= min_v and v <= max_v do
    {:ok, pack_fn.(v)}
  end

  defp encode_int(type, v, _min_v, _max_v, _pack_fn) when is_integer(v) do
    {:error, {:out_of_range, type, v}}
  end

  defp encode_int(type, v, _min_v, _max_v, _pack_fn) do
    {:error, {:invalid_value, type, v}}
  end

  defp encode_ipv4({a, b, c, d})
       when is_integer(a) and a in 0..255 and is_integer(b) and b in 0..255 and
              is_integer(c) and c in 0..255 and is_integer(d) and d in 0..255 do
    {:ok, <<a, b, c, d>>}
  end

  defp encode_ipv4(<<a, b, c, d>>), do: {:ok, <<a, b, c, d>>}

  defp encode_ipv4(n) when is_integer(n) and n >= 0 and n <= 0xFFFF_FFFF do
    {:ok, <<n::big-unsigned-32>>}
  end

  defp encode_ipv4(str) when is_binary(str) do
    parse_ipv4_string(str)
  end

  defp encode_ipv4(other), do: {:error, {:invalid_ipv4, other}}

  defp parse_ipv4_string(str) when is_binary(str) do
    if ascii_no_nul?(str) do
      case :inet.parse_ipv4strict_address(String.to_charlist(str)) do
        {:ok, {a, b, c, d}} -> {:ok, <<a, b, c, d>>}
        {:error, _} -> {:error, {:invalid_ipv4, str}}
      end
    else
      {:error, {:invalid_ipv4, str}}
    end
  end

  defp encode_ipv6({a, b, c, d, e, f, g, h})
       when is_integer(a) and a in 0..0xFFFF and is_integer(b) and b in 0..0xFFFF and
              is_integer(c) and c in 0..0xFFFF and is_integer(d) and d in 0..0xFFFF and
              is_integer(e) and e in 0..0xFFFF and is_integer(f) and f in 0..0xFFFF and
              is_integer(g) and g in 0..0xFFFF and is_integer(h) and h in 0..0xFFFF do
    {:ok,
     <<a::big-unsigned-16, b::big-unsigned-16, c::big-unsigned-16, d::big-unsigned-16,
       e::big-unsigned-16, f::big-unsigned-16, g::big-unsigned-16, h::big-unsigned-16>>}
  end

  defp encode_ipv6(bin) when is_binary(bin) do
    case parse_ipv6_string(bin) do
      {:ok, encoded} ->
        {:ok, encoded}

      :error ->
        if Kernel.byte_size(bin) == 16 do
          {:ok, bin}
        else
          {:error, {:invalid_ipv6, bin}}
        end
    end
  end

  defp encode_ipv6(other), do: {:error, {:invalid_ipv6, other}}

  defp parse_ipv6_string(str) when is_binary(str) do
    if ascii_no_nul?(str) do
      case :inet.parse_ipv6strict_address(String.to_charlist(str)) do
        {:ok, {a, b, c, d, e, f, g, h}} ->
          {:ok,
           <<a::big-unsigned-16, b::big-unsigned-16, c::big-unsigned-16, d::big-unsigned-16,
             e::big-unsigned-16, f::big-unsigned-16, g::big-unsigned-16, h::big-unsigned-16>>}

        {:error, _} ->
          :error
      end
    else
      :error
    end
  end

  defp encode_mac({a, b, c, d, e, f})
       when is_integer(a) and a in 0..255 and is_integer(b) and b in 0..255 and
              is_integer(c) and c in 0..255 and is_integer(d) and d in 0..255 and
              is_integer(e) and e in 0..255 and is_integer(f) and f in 0..255 do
    {:ok, <<a, b, c, d, e, f>>}
  end

  defp encode_mac(<<_::binary-size(6)>> = bin), do: {:ok, bin}

  defp encode_mac(str) when is_binary(str) and Kernel.byte_size(str) == 17 do
    case String.split(str, ":") do
      [o1, o2, o3, o4, o5, o6] ->
        with {:ok, b1} <- parse_hex_byte(o1),
             {:ok, b2} <- parse_hex_byte(o2),
             {:ok, b3} <- parse_hex_byte(o3),
             {:ok, b4} <- parse_hex_byte(o4),
             {:ok, b5} <- parse_hex_byte(o5),
             {:ok, b6} <- parse_hex_byte(o6) do
          {:ok, <<b1, b2, b3, b4, b5, b6>>}
        else
          :error -> {:error, {:invalid_mac, str}}
        end

      _other ->
        {:error, {:invalid_mac, str}}
    end
  end

  defp encode_mac(other), do: {:error, {:invalid_mac, other}}

  defp encode_lpm_ipv4(str) when is_binary(str) do
    case String.split(str, "/") do
      [ip_str, prefix_str] ->
        with {:ok, <<ip_u32::big-unsigned-32>>} <- parse_ipv4_string(ip_str),
             {:ok, prefixlen} <- parse_ipv4_prefixlen(prefix_str) do
          {:ok, pack_lpm_ipv4(ip_u32, prefixlen)}
        else
          _ -> {:error, {:invalid_lpm_ipv4, str}}
        end

      _other ->
        {:error, {:invalid_lpm_ipv4, str}}
    end
  end

  defp encode_lpm_ipv4({ip_input, prefixlen})
       when is_integer(prefixlen) and prefixlen in 0..32 do
    case encode_ipv4(ip_input) do
      {:ok, <<ip_u32::big-unsigned-32>>} ->
        {:ok, pack_lpm_ipv4(ip_u32, prefixlen)}

      {:error, _} ->
        {:error, {:invalid_lpm_ipv4, {ip_input, prefixlen}}}
    end
  end

  defp encode_lpm_ipv4(other), do: {:error, {:invalid_lpm_ipv4, other}}

  defp pack_lpm_ipv4(_ip_u32, 0) do
    <<0::little-unsigned-32, 0::big-unsigned-32>>
  end

  defp pack_lpm_ipv4(ip_u32, prefixlen) when prefixlen in 1..32 do
    mask = 0xFFFF_FFFF <<< (32 - prefixlen) &&& 0xFFFF_FFFF
    masked = ip_u32 &&& mask
    <<prefixlen::little-unsigned-32, masked::big-unsigned-32>>
  end

  defp parse_ipv4_prefixlen("0"), do: {:ok, 0}

  defp parse_ipv4_prefixlen(<<d1>>) when d1 in ?1..?9 do
    {:ok, d1 - ?0}
  end

  defp parse_ipv4_prefixlen(<<d1, d2>>) when d1 in ?1..?9 and d2 in ?0..?9 do
    val = (d1 - ?0) * 10 + (d2 - ?0)
    if val <= 32, do: {:ok, val}, else: :error
  end

  defp parse_ipv4_prefixlen(_other), do: :error

  defp parse_hex_byte(<<hi, lo>>) do
    with {:ok, h} <- hex_nibble(hi),
         {:ok, l} <- hex_nibble(lo) do
      {:ok, h <<< 4 ||| l}
    end
  end

  defp parse_hex_byte(_other), do: :error

  defp hex_nibble(c) when c in ?0..?9, do: {:ok, c - ?0}
  defp hex_nibble(c) when c in ?a..?f, do: {:ok, c - ?a + 10}
  defp hex_nibble(c) when c in ?A..?F, do: {:ok, c - ?A + 10}
  defp hex_nibble(_), do: :error

  defp hex_byte(n) do
    hi = n >>> 4 &&& 0xF
    lo = n &&& 0xF
    <<hex_char(hi), hex_char(lo)>>
  end

  defp hex_char(d) when d < 10, do: ?0 + d
  defp hex_char(d), do: ?a + (d - 10)

  defp ascii_no_nul?(<<>>), do: false
  defp ascii_no_nul?(bin), do: do_ascii_no_nul?(bin)

  defp do_ascii_no_nul?(<<>>), do: true
  defp do_ascii_no_nul?(<<b, rest::binary>>) when b in 0x20..0x7E, do: do_ascii_no_nul?(rest)
  defp do_ascii_no_nul?(_), do: false

  # ==================== Internal Decode Helpers ====================

  defp do_decode(%__MODULE__{kind: :none}, <<>>), do: {:ok, nil}

  defp do_decode(%__MODULE__{kind: :primitive, spec: spec}, bin) do
    decode_primitive(spec, bin)
  end

  defp do_decode(
         %__MODULE__{kind: :array, spec: {:array, _elem_spec, n}, children: %{elem: elem}},
         bin
       ) do
    elem_size = elem.byte_size

    0..(n - 1)
    |> Enum.reduce_while({:ok, []}, fn idx, {:ok, acc} ->
      slice = binary_part(bin, idx * elem_size, elem_size)

      case do_decode(elem, slice) do
        {:ok, val} -> {:cont, {:ok, [val | acc]}}
        {:error, reason} -> {:halt, {:error, {:array_element_decode_error, idx, reason}}}
      end
    end)
    |> case do
      {:ok, vals} -> {:ok, Enum.reverse(vals)}
      {:error, _} = err -> err
    end
  end

  defp do_decode(%__MODULE__{kind: :struct, fields: fields, children: children}, bin) do
    fields
    |> Enum.reduce_while({:ok, %{}}, fn field, {:ok, acc} ->
      child = Map.fetch!(children, field.name)
      slice = binary_part(bin, field.offset, field.size)

      case do_decode(child, slice) do
        {:ok, val} -> {:cont, {:ok, Map.put(acc, field.name, val)}}
        {:error, reason} -> {:halt, {:error, {:field_decode_error, field.name, reason}}}
      end
    end)
  end

  defp do_decode(%__MODULE__{kind: :tuple, fields: fields, children: children}, bin) do
    fields
    |> Enum.reduce_while({:ok, []}, fn field, {:ok, acc} ->
      child = Map.fetch!(children, field.name)
      slice = binary_part(bin, field.offset, field.size)

      case do_decode(child, slice) do
        {:ok, val} -> {:cont, {:ok, [val | acc]}}
        {:error, reason} -> {:halt, {:error, {:tuple_element_decode_error, field.name, reason}}}
      end
    end)
    |> case do
      {:ok, vals} -> {:ok, vals |> Enum.reverse() |> List.to_tuple()}
      {:error, _} = err -> err
    end
  end

  defp decode_primitive(:bool, <<0>>), do: {:ok, false}
  defp decode_primitive(:bool, <<_nonzero>>), do: {:ok, true}

  defp decode_primitive(:u8, <<v::unsigned-8>>), do: {:ok, v}
  defp decode_primitive(:u16, <<v::little-unsigned-16>>), do: {:ok, v}
  defp decode_primitive(:u32, <<v::little-unsigned-32>>), do: {:ok, v}
  defp decode_primitive(:u64, <<v::little-unsigned-64>>), do: {:ok, v}
  defp decode_primitive(:i8, <<v::signed-8>>), do: {:ok, v}
  defp decode_primitive(:i16, <<v::little-signed-16>>), do: {:ok, v}
  defp decode_primitive(:i32, <<v::little-signed-32>>), do: {:ok, v}
  defp decode_primitive(:i64, <<v::little-signed-64>>), do: {:ok, v}
  defp decode_primitive(:be16, <<v::big-unsigned-16>>), do: {:ok, v}
  defp decode_primitive(:be32, <<v::big-unsigned-32>>), do: {:ok, v}
  defp decode_primitive(:be64, <<v::big-unsigned-64>>), do: {:ok, v}
  defp decode_primitive(:ipv4, <<a, b, c, d>>), do: {:ok, {a, b, c, d}}

  defp decode_primitive(
         :ipv6,
         <<a::big-unsigned-16, b::big-unsigned-16, c::big-unsigned-16, d::big-unsigned-16,
           e::big-unsigned-16, f::big-unsigned-16, g::big-unsigned-16, h::big-unsigned-16>>
       ) do
    {:ok, {a, b, c, d, e, f, g, h}}
  end

  defp decode_primitive(:mac, <<a, b, c, d, e, f>>), do: {:ok, {a, b, c, d, e, f}}

  defp decode_primitive(:lpm_ipv4, <<prefixlen::little-unsigned-32, a, b, c, d>>) do
    if prefixlen <= 32 do
      {:ok, {{a, b, c, d}, prefixlen}}
    else
      {:error, {:invalid_lpm_prefixlen, prefixlen}}
    end
  end

  defp decode_primitive({:bytes, _n}, bin), do: {:ok, bin}

  defp decode_primitive({:string, _n}, bin) do
    case :binary.match(bin, <<0>>) do
      {pos, 1} -> {:ok, binary_part(bin, 0, pos)}
      :nomatch -> {:ok, bin}
    end
  end

  # ==================== MapSpec Validation & Diff Helpers ====================

  defp normalize_map_name!(name) when is_atom(name) and not is_nil(name) do
    normalize_map_name!(Atom.to_string(name))
  end

  defp normalize_map_name!(name) when is_binary(name) do
    if Kernel.byte_size(name) == 0 or :binary.match(name, <<0>>) != :nomatch do
      raise ArgumentError, "invalid map name: #{inspect(name)}"
    end

    name
  end

  defp normalize_map_name!(other) do
    raise ArgumentError, "invalid map name: #{inspect(other)}"
  end

  defp validate_map_type!(type) when is_atom(type) do
    unless Map.has_key?(@map_type_ids, type) do
      raise ArgumentError, "unsupported BPF map type: #{inspect(type)}"
    end
  end

  defp validate_map_type!(other) do
    raise ArgumentError, "unsupported BPF map type: #{inspect(other)}"
  end

  defp validate_ringbuf_spec!(name, max_entries, opts) do
    key_opt = Keyword.get(opts, :key, :none)
    val_opt = Keyword.get(opts, :value, :none)

    unless key_opt in [nil, :none] do
      raise ArgumentError,
            "ringbuf map #{inspect(name)} must not specify a key schema, got #{inspect(key_opt)}"
    end

    unless val_opt in [nil, :none] do
      raise ArgumentError,
            "ringbuf map #{inspect(name)} must not specify a value schema, got #{inspect(val_opt)}"
    end

    unless is_integer(max_entries) and max_entries > 0 and (max_entries &&& max_entries - 1) == 0 do
      raise ArgumentError,
            "ringbuf map #{inspect(name)} max_entries must be a positive power-of-two byte size, got #{inspect(max_entries)}"
    end
  end

  defp resolve_map_kv_specs!(name, type, opts) do
    key_spec =
      case Keyword.fetch(opts, :key) do
        {:ok, k} when k not in [nil, :none] ->
          k

        _ ->
          if type in @array_key_map_types do
            :u32
          else
            raise ArgumentError, "map #{inspect(name)} (#{inspect(type)}) requires :key schema"
          end
      end

    val_spec =
      case Keyword.fetch(opts, :value) do
        {:ok, v} when v not in [nil, :none] ->
          v

        _ ->
          if type in [:prog_array, :perf_event_array] do
            :u32
          else
            raise ArgumentError, "map #{inspect(name)} (#{inspect(type)}) requires :value schema"
          end
      end

    {key_spec, val_spec}
  end

  defp validate_map_kv_sizes!(name, type, key_s, val_s) do
    if key_s.byte_size <= 0 do
      raise ArgumentError, "map #{inspect(name)} key size must be positive"
    end

    if val_s.byte_size <= 0 do
      raise ArgumentError, "map #{inspect(name)} value size must be positive"
    end

    if type in @array_key_map_types and key_s.byte_size != 4 do
      raise ArgumentError,
            "map #{inspect(name)} (#{inspect(type)}) requires a 4-byte key, got #{key_s.byte_size} bytes"
    end

    if type in [:prog_array, :perf_event_array] and val_s.byte_size != 4 do
      raise ArgumentError,
            "map #{inspect(name)} (#{inspect(type)}) requires a 4-byte value, got #{val_s.byte_size} bytes"
    end

    if type == :lpm_trie and key_s.byte_size <= 4 do
      raise ArgumentError,
            "lpm_trie map #{inspect(name)} requires key size > 4 bytes (prefixlen + data), got #{key_s.byte_size}"
    end
  end

  defp diff_schema(%__MODULE__{kind: :struct} = old_s, %__MODULE__{kind: :struct} = new_s) do
    old_by_name = Map.new(old_s.fields, fn f -> {f.name, f} end)
    new_by_name = Map.new(new_s.fields, fn f -> {f.name, f} end)

    added = Enum.reject(new_s.fields, fn f -> Map.has_key?(old_by_name, f.name) end)
    removed = Enum.reject(old_s.fields, fn f -> Map.has_key?(new_by_name, f.name) end)

    changed =
      Enum.flat_map(old_s.fields, fn old_f ->
        case Map.fetch(new_by_name, old_f.name) do
          {:ok, new_f} ->
            old_child = Map.fetch!(old_s.children, old_f.name)
            new_child = Map.fetch!(new_s.children, new_f.name)

            if old_child.fingerprint != new_child.fingerprint do
              [
                %{
                  name: old_f.name,
                  old_type: old_f.type,
                  new_type: new_f.type,
                  old_offset: old_f.offset,
                  new_offset: new_f.offset
                }
              ]
            else
              []
            end

          :error ->
            []
        end
      end)

    common_old_order =
      old_s.fields
      |> Enum.map(& &1.name)
      |> Enum.filter(&Map.has_key?(new_by_name, &1))

    common_new_order =
      new_s.fields
      |> Enum.map(& &1.name)
      |> Enum.filter(&Map.has_key?(old_by_name, &1))

    %{
      kind: :struct,
      old_spec: old_s.spec,
      new_spec: new_s.spec,
      added_fields: added,
      removed_fields: removed,
      changed_fields: changed,
      reordered: common_old_order != common_new_order
    }
  end

  defp diff_schema(%__MODULE__{} = old_s, %__MODULE__{} = new_s) do
    %{
      old_kind: old_s.kind,
      new_kind: new_s.kind,
      old_spec: old_s.spec,
      new_spec: new_s.spec,
      old_size: old_s.byte_size,
      new_size: new_s.byte_size
    }
  end

  # ==================== Deterministic SHA-256 Fingerprinting ====================

  defp hash_schema(kind, total_size, fields) do
    encoded_fields =
      Enum.map(fields, fn f ->
        [
          encode_field_name(f.name),
          encode_canonical_spec(f.type),
          <<f.offset::little-unsigned-32, f.size::little-unsigned-32>>,
          Atom.to_string(f.endian),
          <<0>>
        ]
      end)

    iodata = [
      "refract:schema:v1:",
      Atom.to_string(kind),
      <<0, total_size::little-unsigned-32, length(fields)::little-unsigned-32>>,
      encoded_fields
    ]

    :crypto.hash(:sha256, iodata)
  end

  defp hash_map_spec(name, type, max_entries, flags, key_schema, value_schema) do
    iodata = [
      "refract:map_spec:v1:",
      <<Kernel.byte_size(name)::little-unsigned-32>>,
      name,
      Atom.to_string(type),
      <<0, max_entries::little-unsigned-64, flags::little-unsigned-32>>,
      key_schema.fingerprint,
      value_schema.fingerprint
    ]

    :crypto.hash(:sha256, iodata)
  end

  defp encode_field_name(name) when is_atom(name) do
    s = Atom.to_string(name)
    ["a", <<Kernel.byte_size(s)::little-unsigned-32>>, s]
  end

  defp encode_field_name(idx) when is_integer(idx) do
    ["i", <<idx::little-unsigned-32>>]
  end

  defp encode_canonical_spec(atom) when is_atom(atom) do
    s = Atom.to_string(atom)
    ["P", <<Kernel.byte_size(s)::little-unsigned-32>>, s]
  end

  defp encode_canonical_spec({:bytes, n}) do
    ["B", <<n::little-unsigned-32>>]
  end

  defp encode_canonical_spec({:string, n}) do
    ["C", <<n::little-unsigned-32>>]
  end

  defp encode_canonical_spec({:array, elem_spec, n}) do
    ["A", <<n::little-unsigned-32>>, encode_canonical_spec(elem_spec)]
  end

  defp encode_canonical_spec(fields) when is_list(fields) do
    inner =
      Enum.map(fields, fn {name, sub} ->
        [encode_field_name(name), encode_canonical_spec(sub)]
      end)

    ["S", <<length(fields)::little-unsigned-32>>, inner]
  end

  defp encode_canonical_spec(tuple) when is_tuple(tuple) do
    elems = Tuple.to_list(tuple)
    inner = Enum.map(elems, &encode_canonical_spec/1)
    ["T", <<length(elems)::little-unsigned-32>>, inner]
  end
end
