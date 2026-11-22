defmodule Refract.IR do
  @moduledoc """
  Typed intermediate representation (IR) and static safety checker for `Refract`.

  A `%Refract.IR.Module{}` describes a single eBPF ELF object containing one or
  more programs (`:xdp`, `{:tcx, :ingress | :egress}`,
  `{:tracepoint, "category/name"}`) sharing module-level BPF maps.

  Before lowering to eBPF ISA v3, `normalize/1` and `validate/1`:
    * Auto-register a hidden `PERCPU_ARRAY` drop counter
      (`"__refract_rb_drops_<stream>"`, `key_size: 4`, `value_size: 8`,
      `max_entries: 1`) for every declared `:ringbuf` stream.
    * Enforce the 512-byte kernel eBPF stack frame limit per program.
    * Verify map references, key/value sizes, `LPM_TRIE` `BPF_F_NO_PREALLOC`,
      port ranges, CIDR prefixes, and instruction/branch budgets.
    * Compute minimal shared packet header parsing requirements (`:eth`,
      `:ipv4`, `:udp`, `:tcp`) for shared bounds-check fusion.
  """

  import Bitwise

  alias Refract.Packet

  @max_stack_bytes 512
  @default_max_instructions 4096
  @default_max_branches 512

  @bpf_f_no_prealloc 1
  @debug_ringbuf_name "__refract_debug_rb"
  @sample_counter_name "__refract_sample_cnt"
  @pid_filter_map_name "__refract_pid_filter"
  @sni_scratch_map_name "__refract_sni_scratch"
  @sni_flows_map_name "__refract_sni_flows"
  @sni_scratch_size 2304

  @map_type_ids %{
    hash: 1,
    array: 2,
    prog_array: 3,
    percpu_hash: 5,
    percpu_array: 6,
    lru_hash: 9,
    lpm_trie: 11,
    ringbuf: 27
  }

  @xdp_actions [:aborted, :drop, :pass, :tx, :redirect]
  @tcx_actions [:pass, :drop, :next, :redirect]
  @cgroup_skb_actions [:pass, :drop]

  defmodule MapDef do
    @moduledoc """
    Typed BPF map definition inside `%Refract.IR.Module{}`.
    """

    @type kind ::
            :percpu_array
            | :array
            | :prog_array
            | :hash
            | :percpu_hash
            | :lru_hash
            | :lpm_trie
            | :ringbuf

    @type btf_type ::
            :none
            | :u8
            | :u16
            | :u32
            | :u64
            | :lpm_ipv4
            | {:lpm_bytes, pos_integer()}
            | {:bytes, pos_integer()}

    @type t :: %__MODULE__{
            id: atom(),
            name: String.t(),
            kind: kind(),
            key_size: non_neg_integer(),
            value_size: non_neg_integer(),
            max_entries: pos_integer(),
            key_type: btf_type(),
            value_type: btf_type(),
            map_flags: non_neg_integer(),
            hidden: boolean(),
            meta: map()
          }

    defstruct [
      :id,
      :name,
      :kind,
      :key_size,
      :value_size,
      :max_entries,
      :key_type,
      :value_type,
      map_flags: 0,
      hidden: false,
      meta: %{}
    ]
  end

  defmodule Op do
    @moduledoc """
    Typed IR operation emitted by a `Refract.Plug` or DSL statement.
    """

    @type op_kind ::
            :drop_invalid
            | :match_l4_port
            | :blocklist_lookup
            | :tls_sni
            | :tls_sni_c
            | :inline_c
            | :count_packets
            | :count_tracepoint
            | :emit_ringbuf
            | :scope
            | :alloc_stack
            | :return

    @type t :: %__MODULE__{
            op: op_kind(),
            args: map(),
            plug: module() | nil,
            plug_id: non_neg_integer(),
            file: String.t() | nil,
            line: non_neg_integer() | nil,
            desc: String.t() | nil,
            stack_bytes: non_neg_integer()
          }

    defstruct [
      :op,
      args: %{},
      plug: nil,
      plug_id: 0,
      file: nil,
      line: nil,
      desc: nil,
      stack_bytes: 0
    ]
  end

  defmodule Program do
    @moduledoc """
    Typed eBPF program entry inside `%Refract.IR.Module{}`.
    """

    @type hook ::
            :xdp
            | {:tcx, :ingress | :egress}
            | {:cgroup_skb, :ingress | :egress}
            | {:tracepoint, String.t()}

    @type t :: %__MODULE__{
            name: atom(),
            c_name: String.t(),
            hook: hook(),
            section: String.t(),
            ops: [Op.t()],
            default_action: atom(),
            meta: map()
          }

    defstruct [
      :name,
      :c_name,
      :hook,
      :section,
      ops: [],
      default_action: :pass,
      meta: %{}
    ]
  end

  defmodule Module do
    @moduledoc """
    Root IR container representing a multi-program, multi-map eBPF ELF object.
    """

    @type t :: %__MODULE__{
            module: atom() | nil,
            license: String.t(),
            maps: [MapDef.t()],
            programs: [Program.t()],
            globals: [map()],
            c_preamble: [String.t() | map()],
            compiler_opts: keyword(),
            meta: map()
          }

    defstruct [
      :module,
      license: "GPL",
      maps: [],
      programs: [],
      globals: [],
      c_preamble: [],
      compiler_opts: [],
      meta: %{}
    ]
  end

  @doc """
  Returns the kernel `bpf_map_type` integer for a supported IR map kind.
  """
  def map_type_id(kind) when is_atom(kind), do: Map.fetch(@map_type_ids, kind)

  @doc """
  Returns the `BPF_F_NO_PREALLOC` flag constant (`1`).
  """
  def bpf_f_no_prealloc, do: @bpf_f_no_prealloc

  @doc """
  Returns the maximum eBPF stack frame size in bytes (`512`).
  """
  def max_stack_bytes, do: @max_stack_bytes

  @doc """
  Returns the canonical hidden `PERCPU_ARRAY` drop counter map name for a
  `:ringbuf` stream name.
  """
  def drop_counter_name(stream_name) when is_atom(stream_name) do
    drop_counter_name(Atom.to_string(stream_name))
  end

  def drop_counter_name(stream_name) when is_binary(stream_name) do
    "__refract_rb_drops_" <> stream_name
  end

  @doc """
  Returns the hidden drop counter map ID atom for a `:ringbuf` stream.
  """
  def drop_counter_id(stream_name) do
    stream_name |> drop_counter_name() |> String.to_atom()
  end

  @doc """
  Returns the canonical hidden debug RingBuf map name (`"__refract_debug_rb"`).
  """
  def debug_ringbuf_name, do: @debug_ringbuf_name

  @doc """
  Returns the canonical hidden debug RingBuf drop counter map name.
  """
  def debug_drop_counter_name, do: drop_counter_name(@debug_ringbuf_name)

  @doc """
  Returns the canonical hidden per-CPU sampling sequence counter map name.
  """
  def sample_counter_name, do: @sample_counter_name

  @doc """
  Returns the canonical hidden tracepoint OS PID filter `HASH` map name.
  """
  def pid_filter_map_name, do: @pid_filter_map_name

  @doc """
  Returns the canonical hidden `PERCPU_ARRAY` scratch map name used by `:tls_sni`.
  """
  def sni_scratch_map_name, do: @sni_scratch_map_name

  @doc """
  Returns the canonical hidden `LRU_HASH` 5-tuple flow cache map name used by `:tls_sni`.
  """
  def sni_flows_map_name, do: @sni_flows_map_name

  @doc """
  Constructs the hidden `PERCPU_ARRAY` scratch buffer map (`value_size: 2304`,
  `max_entries: 1`) used by `Refract.Plugs.TLSSNI`.
  """
  def sni_scratch_map do
    %MapDef{
      id: String.to_atom(@sni_scratch_map_name),
      name: @sni_scratch_map_name,
      kind: :percpu_array,
      key_size: 4,
      value_size: @sni_scratch_size,
      max_entries: 1,
      key_type: :u32,
      value_type: {:bytes, @sni_scratch_size},
      map_flags: 0,
      hidden: true,
      meta: %{tls_sni_scratch: true}
    }
  end

  @doc """
  Constructs the hidden 5-tuple `LRU_HASH` flow verdict cache (`key_size: 12`,
  `value_size: 4`) used by `Refract.Plugs.TLSSNI`.
  """
  def sni_flows_map(opts \\ []) when is_list(opts) do
    %MapDef{
      id: String.to_atom(@sni_flows_map_name),
      name: @sni_flows_map_name,
      kind: :lru_hash,
      key_size: 12,
      value_size: 4,
      max_entries: Keyword.get(opts, :max_entries, 65_536),
      key_type: {:bytes, 12},
      value_type: :u32,
      map_flags: 0,
      hidden: true,
      meta: %{tls_sni_flows: true}
    }
  end

  @doc """
  Constructs the hidden `HASH` map definition (`4B u32 PID -> 4B u32`) used to
  filter tracepoint invocations to selected OS PIDs.
  """
  def pid_filter_map(opts \\ []) when is_list(opts) do
    %MapDef{
      id: String.to_atom(@pid_filter_map_name),
      name: @pid_filter_map_name,
      kind: :hash,
      key_size: 4,
      value_size: 4,
      max_entries: Keyword.get(opts, :max_entries, 1024),
      key_type: :u32,
      value_type: :u32,
      map_flags: 0,
      hidden: true,
      meta: %{pid_filter: true}
    }
  end

  @doc """
  Returns `true` when `program` has tracepoint PID filtering enabled.
  """
  def pid_filter_enabled?(%Program{hook: {:tracepoint, _}, meta: meta}) when is_map(meta) do
    Map.get(meta, :filter_pids, false) == true or
      (is_list(Map.get(meta, :pids)) and meta.pids != [])
  end

  def pid_filter_enabled?(_), do: false

  @doc """
  Returns a copy of `ir` with tracepoint PID filtering enabled on all
  tracepoint programs, injecting the hidden `"__refract_pid_filter"` `HASH` map.
  """
  def with_pid_filter(%Module{} = ir, opts \\ []) when is_list(opts) do
    pids = Keyword.get(opts, :pids)

    programs =
      Enum.map(ir.programs, fn
        %Program{hook: {:tracepoint, _}} = prog ->
          meta = Map.put(prog.meta || %{}, :filter_pids, true)
          meta = if is_list(pids), do: Map.put(meta, :pids, pids), else: meta
          %{prog | meta: meta}

        other ->
          other
      end)

    normalize(%{ir | programs: programs})
  end

  @doc """
  Flattens a list of IR ops including nested `:scope` inner ops.
  """
  def flatten_ops(ops) when is_list(ops) do
    Enum.flat_map(ops, fn
      %Op{op: :scope, args: args} = op ->
        inner = Map.get(args, :ops, [])
        if is_list(inner), do: [op | flatten_ops(inner)], else: [op]

      %Op{} = op ->
        [op]
    end)
  end

  @doc """
  Constructs a `%Refract.IR.MapDef{}` for a counter map (`:percpu_array` by
  default).
  """
  def counter_map(id, opts \\ []) when is_atom(id) and is_list(opts) do
    kind =
      case Keyword.get(opts, :type) do
        :array -> :array
        :percpu_array -> :percpu_array
        nil -> if Keyword.get(opts, :percpu, true), do: :percpu_array, else: :array
        other -> other
      end

    default_entries = if Keyword.get(opts, :bytes, false), do: 2, else: 1
    max_entries = Keyword.get(opts, :max_entries, default_entries)
    name = Keyword.get(opts, :name, Atom.to_string(id))

    %MapDef{
      id: id,
      name: name,
      kind: kind,
      key_size: 4,
      value_size: 8,
      max_entries: max_entries,
      key_type: :u32,
      value_type: :u64,
      map_flags: Keyword.get(opts, :map_flags, 0),
      hidden: Keyword.get(opts, :hidden, false),
      meta: Keyword.get(opts, :meta, %{})
    }
  end

  @doc """
  Constructs a `%Refract.IR.MapDef{}` for an IPv4 (`:lru_hash`, `:hash`,
  `:lpm_ipv4`) or reversed-FQDN domain (`:lpm_domain`) blocklist.
  """
  def blocklist_map(id, opts \\ []) when is_atom(id) and is_list(opts) do
    type = Keyword.get(opts, :type, :lru_hash)
    max_entries = Keyword.get(opts, :max_entries, 10_000)
    name = Keyword.get(opts, :name, Atom.to_string(id))

    {kind, key_size, key_type, default_flags} =
      case type do
        t when t in [:lpm_ipv4, :lpm_trie, :cidr] ->
          {:lpm_trie, 8, :lpm_ipv4, @bpf_f_no_prealloc}

        t when t in [:lpm_domain, :domain, :fqdn] ->
          {:lpm_trie, 260, {:lpm_bytes, 256}, @bpf_f_no_prealloc}

        t when t in [:hash, :ipv4_hash] ->
          {:hash, 4, :u32, 0}

        t when t in [:lru_hash, :ipv4_lru_hash] ->
          {:lru_hash, 4, :u32, 0}

        other ->
          {other, 4, :u32, 0}
      end

    %MapDef{
      id: id,
      name: name,
      kind: kind,
      key_size: Keyword.get(opts, :key_size, key_size),
      value_size: Keyword.get(opts, :value_size, 4),
      max_entries: max_entries,
      key_type: Keyword.get(opts, :key_type, key_type),
      value_type: Keyword.get(opts, :value_type, :u32),
      map_flags: Keyword.get(opts, :map_flags, default_flags),
      hidden: Keyword.get(opts, :hidden, false),
      meta: Keyword.get(opts, :meta, %{})
    }
  end

  @doc """
  Constructs a `%Refract.IR.MapDef{}` for an IPv4 or reversed-FQDN domain
  allowlist (symmetric to `blocklist_map/2`, tagged with `meta.role = :allowlist`).
  """
  def allowlist_map(id, opts \\ []) when is_atom(id) and is_list(opts) do
    meta = opts |> Keyword.get(:meta, %{}) |> Map.put(:role, :allowlist)
    blocklist_map(id, Keyword.put(opts, :meta, meta))
  end

  @doc """
  Constructs a `%Refract.IR.MapDef{}` for a RingBuf event stream.
  """
  def stream_map(id, opts \\ []) when is_atom(id) and is_list(opts) do
    name = Keyword.get(opts, :name, Atom.to_string(id))

    max_entries =
      case Keyword.fetch(opts, :max_entries) do
        {:ok, bytes} -> bytes
        :error -> Keyword.get(opts, :ringbuf_kb, 256) * 1024
      end

    %MapDef{
      id: id,
      name: name,
      kind: :ringbuf,
      key_size: 0,
      value_size: 0,
      max_entries: max_entries,
      key_type: :none,
      value_type: :none,
      map_flags: Keyword.get(opts, :map_flags, 0),
      hidden: Keyword.get(opts, :hidden, false),
      meta: Keyword.get(opts, :meta, %{})
    }
  end

  @doc """
  Derives the canonical libbpf ELF section name for a program hook.
  """
  def section_for_hook(:xdp), do: "xdp"
  def section_for_hook({:tcx, :ingress}), do: "tcx/ingress"
  def section_for_hook({:tcx, :egress}), do: "tcx/egress"
  def section_for_hook({:cgroup_skb, :ingress}), do: "cgroup_skb/ingress"
  def section_for_hook({:cgroup_skb, :egress}), do: "cgroup_skb/egress"
  def section_for_hook({:tracepoint, target}) when is_binary(target), do: "tracepoint/" <> target

  @doc """
  Derives the default ELF function symbol name for a program hook and name.
  """
  def default_c_name(:xdp, name), do: "xdp_" <> to_string(name)
  def default_c_name({:tcx, _dir}, name), do: "tcx_" <> to_string(name)
  def default_c_name({:cgroup_skb, _dir}, name), do: "cgroup_" <> to_string(name)
  def default_c_name({:tracepoint, _target}, name), do: "tp_" <> to_string(name)

  @doc """
  Normalizes a `%Refract.IR.Module{}`:
    * Fills missing `name`, `section`, `c_name`, and `LPM_TRIE` `BPF_F_NO_PREALLOC`.
    * Assigns stable 1-based `plug_id` indices per program when unset.
    * Auto-injects hidden `"__refract_rb_drops_<stream>"` `PERCPU_ARRAY` maps
      for every declared `:ringbuf` stream.
    * Auto-injects hidden `"__refract_sample_cnt"` `PERCPU_ARRAY` when any op
      uses sampling (`every > 1`) or `debug_trace` uses `sample > 1`.
  """
  def normalize(%Module{} = ir) do
    maps =
      ir.maps
      |> Enum.map(&normalize_map/1)
      |> inject_ringbuf_drop_counters()

    programs = Enum.map(ir.programs, &normalize_program/1)

    sampler_count = count_samplers(programs, ir.meta)

    maps =
      if sampler_count > 0 do
        ensure_sample_counter_map(maps, sampler_count)
      else
        maps
      end

    maps =
      if Enum.any?(programs, &pid_filter_enabled?/1) do
        ensure_pid_filter_map(maps)
      else
        maps
      end

    maps =
      case max_sni_flow_entries(programs) do
        nil -> maps
        flow_entries -> maps |> ensure_sni_scratch_map() |> ensure_sni_flows_map(flow_entries)
      end

    %{ir | maps: maps, programs: programs}
  end

  @doc """
  Returns a copy of `ir` configured for live zero-downtime debug tracing.

  Injects the hidden `"__refract_debug_rb"` `:ringbuf` stream, its hidden
  `"__refract_rb_drops___refract_debug_rb"` drop counter, and sets
  `meta[:debug_trace]` and `meta[:debug_sample]`.
  """
  def with_debug_trace(%Module{} = ir, opts \\ []) when is_list(opts) do
    sample = Keyword.get(opts, :sample, 1)
    ringbuf_kb = Keyword.get(opts, :ringbuf_kb, 256)

    debug_rb =
      stream_map(String.to_atom(@debug_ringbuf_name),
        name: @debug_ringbuf_name,
        ringbuf_kb: ringbuf_kb,
        hidden: true,
        meta: %{debug_trace: true}
      )

    maps =
      if Enum.any?(ir.maps, &(&1.name == @debug_ringbuf_name)) do
        ir.maps
      else
        ir.maps ++ [debug_rb]
      end

    meta =
      ir.meta
      |> Map.put(:debug_trace, true)
      |> Map.put(:debug_sample, sample)

    normalize(%{ir | maps: maps, meta: meta})
  end

  @doc """
  Analyzes a `%Refract.IR.Program{}` to determine which packet header parsing
  checks (`:eth`, `:ipv4`, `:udp`, `:tcp`) are required so the compiler can
  emit shared bounds checks once at the prologue.
  """
  def analyze_headers(prog, opts \\ [])

  def analyze_headers(%Program{hook: {:tracepoint, _}}, _opts) do
    %{
      headers: [],
      max_level: :none,
      needs_pkt_len: false,
      needs_header_cache: false
    }
  end

  def analyze_headers(%Program{} = prog, opts) do
    debug_trace = Keyword.get(opts, :debug_trace, false)
    is_l3? = match?({:cgroup_skb, _}, prog.hook)

    acc0 = %{
      eth: debug_trace and not is_l3?,
      ipv4: debug_trace,
      udp: debug_trace,
      tcp: debug_trace,
      needs_pkt_len: false,
      needs_header_cache: debug_trace
    }

    acc = analyze_ops_headers(prog.ops, acc0, is_l3?)

    headers =
      []
      |> maybe_append(acc.eth, :eth)
      |> maybe_append(acc.ipv4, :ipv4)
      |> maybe_append(acc.udp, :udp)
      |> maybe_append(acc.tcp, :tcp)

    max_level =
      cond do
        acc.udp or acc.tcp -> :l4
        acc.ipv4 -> :ipv4
        acc.eth -> :eth
        true -> :none
      end

    %{
      headers: headers,
      max_level: max_level,
      needs_pkt_len: acc.needs_pkt_len,
      needs_header_cache: acc.needs_header_cache
    }
  end

  defp analyze_ops_headers(ops, acc0, is_l3?) do
    need_eth = not is_l3?

    Enum.reduce(ops, acc0, fn %Op{op: op, args: args}, acc ->
      acc =
        if Map.get(args, :emit) != nil do
          %{
            acc
            | eth: acc.eth or need_eth,
              ipv4: true,
              udp: true,
              tcp: true,
              needs_header_cache: true
          }
        else
          acc
        end

      case op do
        :drop_invalid ->
          %{acc | eth: acc.eth or need_eth, ipv4: true}

        :blocklist_lookup ->
          %{acc | eth: acc.eth or need_eth, ipv4: true, needs_header_cache: true}

        :tls_sni ->
          %{acc | eth: acc.eth or need_eth, ipv4: true, tcp: true, needs_header_cache: true}

        :tls_sni_c ->
          %{acc | eth: acc.eth or need_eth, ipv4: true, tcp: true, needs_header_cache: true}

        :inline_c ->
          %{
            acc
            | eth: acc.eth or need_eth,
              ipv4: true,
              udp: true,
              tcp: true,
              needs_pkt_len: true,
              needs_header_cache: true
          }

        :match_l4_port ->
          proto = Map.get(args, :proto)

          %{
            acc
            | eth: acc.eth or need_eth,
              ipv4: true,
              udp: acc.udp or proto == :udp,
              tcp: acc.tcp or proto == :tcp,
              needs_header_cache: true
          }

        :scope ->
          proto = Map.get(args, :proto, :any)
          inner_ops = Map.get(args, :ops, [])

          acc = %{
            acc
            | eth: acc.eth or need_eth,
              ipv4: true,
              udp: acc.udp or proto in [:udp, :any],
              tcp: acc.tcp or proto in [:tcp, :any],
              needs_header_cache: true
          }

          if is_list(inner_ops), do: analyze_ops_headers(inner_ops, acc, is_l3?), else: acc

        :emit_ringbuf ->
          %{
            acc
            | eth: acc.eth or need_eth,
              ipv4: true,
              udp: true,
              tcp: true,
              needs_header_cache: true
          }

        :count_packets ->
          if Map.get(args, :bytes, false) do
            %{acc | needs_pkt_len: true}
          else
            acc
          end

        _ ->
          acc
      end
    end)
  end

  @doc """
  Computes exact kernel stack bytes required by `program` within `ir_module`.
  """
  def stack_bytes(%Program{} = prog, %Module{} = ir, opts \\ []) do
    debug_trace = Keyword.get(opts, :debug_trace, Map.get(ir.meta, :debug_trace, false))
    hdrs = analyze_headers(prog, debug_trace: debug_trace)
    all_ops = flatten_ops(prog.ops)

    uses_map_lookup =
      debug_trace or
        pid_filter_enabled?(prog) or
        Enum.any?(all_ops, fn %Op{op: op, args: args} ->
          op in [:blocklist_lookup, :tls_sni, :count_packets, :count_tracepoint, :emit_ringbuf] or
            Map.get(args, :count) != nil or Map.get(args, :emit) != nil
        end)

    scratch_bytes = if uses_map_lookup, do: 8, else: 0
    cache_bytes = if hdrs.needs_header_cache, do: 16, else: 0

    extra_bytes =
      Enum.reduce(all_ops, 0, fn %Op{op: op, args: args, stack_bytes: sb}, acc ->
        op_extra = if op == :alloc_stack, do: Map.get(args, :bytes, 0), else: 0
        acc + max(sb, 0) + max(op_extra, 0)
      end)

    align_up_8(scratch_bytes + cache_bytes + extra_bytes)
  end

  @doc """
  Estimates instruction and branch counts for static budget validation.
  """
  def estimate_budget(%Program{} = prog, %Module{} = ir, opts \\ []) do
    debug_trace = Keyword.get(opts, :debug_trace, Map.get(ir.meta, :debug_trace, false))
    hdrs = analyze_headers(prog, debug_trace: debug_trace)

    {base_insns, base_branches} =
      case hdrs.max_level do
        :none -> {4, 0}
        :eth -> {12, 1}
        :ipv4 -> {24, 4}
        :l4 -> {36, 7}
      end

    {pid_insns, pid_branches} = if pid_filter_enabled?(prog), do: {12, 1}, else: {0, 0}

    Enum.reduce(
      prog.ops,
      %{instructions: base_insns + pid_insns, branches: base_branches + pid_branches},
      fn op, acc ->
        {di, db} = estimate_op_cost(op, debug_trace)
        %{instructions: acc.instructions + di, branches: acc.branches + db}
      end
    )
  end

  @doc """
  Validates a `%Refract.IR.Module{}` statically.

  Options:
    * `:max_stack_bytes` - default `512`
    * `:max_instructions` - default `4096`
    * `:max_branches` - default `512`
    * `:debug_trace` - validate including debug-trace overhead

  Returns `{:ok, normalized_ir}` or `{:error, [reason, ...]}`.
  """
  def validate(%Module{} = ir, opts \\ []) when is_list(opts) do
    ir = normalize(ir)
    max_stack = Keyword.get(opts, :max_stack_bytes, @max_stack_bytes)
    max_insns = Keyword.get(opts, :max_instructions, @default_max_instructions)
    max_branches = Keyword.get(opts, :max_branches, @default_max_branches)
    debug_trace = Keyword.get(opts, :debug_trace, Map.get(ir.meta, :debug_trace, false))

    errors =
      []
      |> validate_maps(ir.maps)
      |> validate_globals(ir.globals)
      |> validate_programs(ir, max_stack, max_insns, max_branches, debug_trace)
      |> validate_debug_sample(ir.meta)

    case Enum.reverse(errors) do
      [] -> {:ok, ir}
      errs -> {:error, errs}
    end
  end

  @doc """
  Like `validate/2`, returning the normalized `%Refract.IR.Module{}` or raising
  `ArgumentError` with a detailed validation report.
  """
  def validate!(%Module{} = ir, opts \\ []) do
    case validate(ir, opts) do
      {:ok, validated} ->
        validated

      {:error, errors} ->
        msg =
          errors
          |> Enum.map(&format_error/1)
          |> Enum.join("\n  - ")

        raise ArgumentError, "Refract IR validation failed:\n  - " <> msg
    end
  end

  @doc """
  Formats a single IR validation error term into a human-readable message.
  """
  def format_error({:stack_limit_exceeded, prog, bytes, limit}) do
    "program #{inspect(prog)} requires #{bytes} bytes of stack, exceeding the #{limit}-byte eBPF limit"
  end

  def format_error({:instruction_budget_exceeded, prog, count, limit}) do
    "program #{inspect(prog)} requires ~#{count} instructions, exceeding budget of #{limit}"
  end

  def format_error({:branch_budget_exceeded, prog, count, limit}) do
    "program #{inspect(prog)} requires ~#{count} branches, exceeding budget of #{limit}"
  end

  def format_error({:unknown_map, prog, map_id}) do
    "program #{inspect(prog)} references undeclared map #{inspect(map_id)}"
  end

  def format_error({:incompatible_map_kind, prog, map_id, actual, expected}) do
    "program #{inspect(prog)} expects map #{inspect(map_id)} kind in #{inspect(expected)}, got #{inspect(actual)}"
  end

  def format_error({:incompatible_map_sizes, prog, map_id, actual, expected}) do
    "program #{inspect(prog)} expects map #{inspect(map_id)} sizes #{inspect(expected)}, got #{inspect(actual)}"
  end

  def format_error({:counter_slot_out_of_bounds, prog, map_id, slot, max_entries}) do
    "program #{inspect(prog)} accesses slot #{slot} of counter #{inspect(map_id)} with max_entries=#{max_entries}"
  end

  def format_error({:invalid_port, prog, port}) do
    "program #{inspect(prog)} has invalid L4 port #{inspect(port)} (expected integer in 1..65535)"
  end

  def format_error({:invalid_cidr, prog, cidr}) do
    "program #{inspect(prog)} has invalid IPv4 CIDR #{inspect(cidr)}"
  end

  def format_error({:invalid_scope_proto, prog, proto}) do
    "program #{inspect(prog)} has invalid scope proto #{inspect(proto)} (expected :tcp, :udp, or :any)"
  end

  def format_error({:invalid_scope_match, prog, match}) do
    "program #{inspect(prog)} has invalid scope match #{inspect(match)} (expected :dport, :sport, or :either)"
  end

  def format_error({:invalid_pid_filter, prog, pids}) do
    "program #{inspect(prog)} has invalid PID filter #{inspect(pids)} (expected list of positive integers)"
  end

  def format_error({:unsupported_hook_for_op, prog, op, hook, allowed}) do
    "program #{inspect(prog)} uses #{inspect(op)} on unsupported hook #{inspect(hook)} (expected #{inspect(allowed)})"
  end

  def format_error({:invalid_tls_sni_option, prog, key, val}) do
    "program #{inspect(prog)} has invalid :tls_sni option #{inspect(key)}=#{inspect(val)}"
  end

  def format_error({:duplicate_global_name, name}) do
    "duplicate global variable declaration #{inspect(name)}"
  end

  def format_error({:invalid_global, name, reason}) do
    "invalid global variable #{inspect(name)}: #{inspect(reason)}"
  end

  def format_error({:invalid_inline_c, prog, reason}) do
    "program #{inspect(prog)} has invalid inline C block: #{inspect(reason)}"
  end

  def format_error(other), do: inspect(other)

  # ==================== Internal Normalization ====================

  defp normalize_map(%MapDef{} = m) do
    name = m.name || Atom.to_string(m.id)
    id = m.id || String.to_atom(name)

    flags =
      if m.kind == :lpm_trie and m.map_flags == 0 do
        @bpf_f_no_prealloc
      else
        m.map_flags
      end

    {key_type, val_type} =
      case m.kind do
        :ringbuf ->
          {:none, :none}

        :lpm_trie ->
          default_lpm_key =
            if is_integer(m.key_size) and m.key_size > 8 do
              {:lpm_bytes, m.key_size - 4}
            else
              :lpm_ipv4
            end

          {m.key_type || default_lpm_key, m.value_type || infer_btf_type(m.value_size)}

        _ ->
          {m.key_type || infer_btf_type(m.key_size), m.value_type || infer_btf_type(m.value_size)}
      end

    %{
      m
      | id: id,
        name: name,
        map_flags: flags,
        key_type: key_type,
        value_type: val_type
    }
  end

  defp infer_btf_type(0), do: :none
  defp infer_btf_type(1), do: :u8
  defp infer_btf_type(2), do: :u16
  defp infer_btf_type(4), do: :u32
  defp infer_btf_type(8), do: :u64
  defp infer_btf_type(n) when is_integer(n) and n > 0, do: {:bytes, n}
  defp infer_btf_type(_), do: :u32

  defp inject_ringbuf_drop_counters(maps) do
    existing_names = MapSet.new(maps, & &1.name)

    {extra, _seen} =
      Enum.reduce(maps, {[], existing_names}, fn
        %MapDef{kind: :ringbuf, name: rb_name}, {acc, seen} ->
          drop_name = drop_counter_name(rb_name)

          if MapSet.member?(seen, drop_name) do
            {acc, seen}
          else
            drop_map =
              counter_map(String.to_atom(drop_name),
                name: drop_name,
                type: :percpu_array,
                max_entries: 1,
                hidden: true,
                meta: %{drop_counter_for: rb_name}
              )

            {[drop_map | acc], MapSet.put(seen, drop_name)}
          end

        _other, acc ->
          acc
      end)

    maps ++ Enum.reverse(extra)
  end

  defp normalize_program(%Program{} = p) do
    section = p.section || section_for_hook(p.hook)
    c_name = p.c_name || default_c_name(p.hook, p.name)
    {ops, _next_id} = assign_plug_ids(p.ops, 1)
    %{p | section: section, c_name: c_name, ops: ops}
  end

  defp assign_plug_ids(ops, idx0) do
    Enum.map_reduce(ops, idx0, fn %Op{} = op, idx ->
      {op, next_idx} =
        if op.plug_id && op.plug_id > 0 do
          {op, max(idx, op.plug_id + 1)}
        else
          {%{op | plug_id: idx}, idx + 1}
        end

      if op.op == :scope and is_list(Map.get(op.args, :ops)) do
        {inner_ops, after_inner} = assign_plug_ids(op.args.ops, next_idx)
        {%{op | args: Map.put(op.args, :ops, inner_ops)}, after_inner}
      else
        {op, next_idx}
      end
    end)
  end

  defp count_samplers(programs, meta) do
    op_samplers =
      Enum.reduce(programs, 0, fn prog, acc ->
        Enum.count(flatten_ops(prog.ops), fn
          %Op{op: :emit_ringbuf, args: %{every: n}} when is_integer(n) and n > 1 -> true
          _ -> false
        end) + acc
      end)

    debug_samplers =
      if Map.get(meta, :debug_trace, false) and Map.get(meta, :debug_sample, 1) > 1 do
        length(programs)
      else
        0
      end

    op_samplers + debug_samplers
  end

  defp ensure_sample_counter_map(maps, sampler_count) do
    case Enum.find_index(maps, &(&1.name == @sample_counter_name)) do
      nil ->
        maps ++
          [
            counter_map(String.to_atom(@sample_counter_name),
              name: @sample_counter_name,
              type: :percpu_array,
              max_entries: sampler_count,
              hidden: true,
              meta: %{sample_counter: true}
            )
          ]

      idx ->
        List.update_at(maps, idx, fn m ->
          %{m | max_entries: max(m.max_entries, sampler_count)}
        end)
    end
  end

  defp ensure_pid_filter_map(maps) do
    if Enum.any?(maps, &(&1.name == @pid_filter_map_name)) do
      maps
    else
      maps ++ [pid_filter_map()]
    end
  end

  defp max_sni_flow_entries(programs) do
    programs
    |> Enum.flat_map(&flatten_ops(&1.ops))
    |> Enum.reduce(nil, fn
      %Op{op: :tls_sni, args: args}, acc ->
        entries = Map.get(args, :flow_entries, 65_536)
        if is_nil(acc), do: entries, else: max(acc, entries)

      _other, acc ->
        acc
    end)
  end

  defp ensure_sni_scratch_map(maps) do
    if Enum.any?(maps, &(&1.name == @sni_scratch_map_name)) do
      maps
    else
      maps ++ [sni_scratch_map()]
    end
  end

  defp ensure_sni_flows_map(maps, max_entries) do
    case Enum.find_index(maps, &(&1.name == @sni_flows_map_name)) do
      nil ->
        maps ++ [sni_flows_map(max_entries: max_entries)]

      idx ->
        List.update_at(maps, idx, fn m ->
          %{m | max_entries: max(m.max_entries, max_entries)}
        end)
    end
  end

  # ==================== Static Safety Validation ====================

  defp validate_maps(errors, maps) do
    {errors, _names, _ids} =
      Enum.reduce(maps, {errors, MapSet.new(), MapSet.new()}, fn %MapDef{} = m,
                                                                 {errs, names, ids} ->
        errs =
          if not is_binary(m.name) or m.name == "" do
            [{:invalid_map_name, m.id} | errs]
          else
            errs
          end

        errs =
          if MapSet.member?(names, m.name) do
            [{:duplicate_map_name, m.name} | errs]
          else
            errs
          end

        errs =
          if MapSet.member?(ids, m.id) do
            [{:duplicate_map_id, m.id} | errs]
          else
            errs
          end

        errs = validate_single_map(errs, m)
        {errs, MapSet.put(names, m.name), MapSet.put(ids, m.id)}
      end)

    errors
  end

  defp validate_single_map(errs, %MapDef{} = m) do
    errs =
      if Map.has_key?(@map_type_ids, m.kind) do
        errs
      else
        [{:unsupported_map_kind, m.name, m.kind} | errs]
      end

    errs =
      if is_integer(m.max_entries) and m.max_entries > 0 do
        errs
      else
        [{:invalid_max_entries, m.name, m.max_entries} | errs]
      end

    case m.kind do
      :ringbuf ->
        errs =
          if is_integer(m.max_entries) and m.max_entries >= 4096 and
               band(m.max_entries, m.max_entries - 1) == 0 do
            errs
          else
            [{:invalid_ringbuf_size, m.name, m.max_entries} | errs]
          end

        if m.key_size == 0 and m.value_size == 0 do
          errs
        else
          [{:invalid_ringbuf_key_value, m.name, {m.key_size, m.value_size}} | errs]
        end

      :lpm_trie ->
        errs =
          if band(m.map_flags, @bpf_f_no_prealloc) == @bpf_f_no_prealloc do
            errs
          else
            [{:lpm_trie_missing_no_prealloc, m.name} | errs]
          end

        errs =
          if is_integer(m.key_size) and m.key_size >= 5 do
            errs
          else
            [{:invalid_lpm_key_size, m.name, m.key_size} | errs]
          end

        if is_integer(m.value_size) and m.value_size >= 1 do
          errs
        else
          [{:invalid_value_size, m.name, m.value_size} | errs]
        end

      :prog_array ->
        if m.key_size == 4 and m.value_size == 4 do
          errs
        else
          [{:incompatible_map_sizes, m.name, m.id, {m.key_size, m.value_size}, {4, 4}} | errs]
        end

      k when k in [:percpu_array, :array] ->
        errs =
          if m.key_size == 4 do
            errs
          else
            [{:invalid_array_key_size, m.name, m.key_size} | errs]
          end

        if is_integer(m.value_size) and m.value_size >= 1 do
          errs
        else
          [{:invalid_value_size, m.name, m.value_size} | errs]
        end

      k when k in [:hash, :lru_hash, :percpu_hash] ->
        errs =
          if is_integer(m.key_size) and m.key_size >= 1 do
            errs
          else
            [{:invalid_key_size, m.name, m.key_size} | errs]
          end

        if is_integer(m.value_size) and m.value_size >= 1 do
          errs
        else
          [{:invalid_value_size, m.name, m.value_size} | errs]
        end

      _ ->
        errs
    end
  end

  defp validate_globals(errors, globals) when is_list(globals) do
    {errors, _seen} =
      Enum.reduce(globals, {errors, MapSet.new()}, fn
        %{name: name, type: type} = g, {errs, seen} ->
          errs =
            if is_binary(name) and Regex.match?(~r/^[A-Za-z_][A-Za-z0-9_]*$/, name) do
              errs
            else
              [{:invalid_global, name, :invalid_identifier} | errs]
            end

          errs =
            if MapSet.member?(seen, name) do
              [{:duplicate_global_name, name} | errs]
            else
              errs
            end

          errs =
            case Refract.Schema.compile(type) do
              {:ok, _} -> errs
              {:error, reason} -> [{:invalid_global, name, reason} | errs]
            end

          errs =
            if is_boolean(Map.get(g, :readonly, true)) do
              errs
            else
              [{:invalid_global, name, {:invalid_readonly, Map.get(g, :readonly)}} | errs]
            end

          {errs, MapSet.put(seen, name)}

        bad, {errs, seen} ->
          {[{:invalid_global, bad, :malformed_global_spec} | errs], seen}
      end)

    errors
  end

  defp validate_globals(errors, _), do: errors

  defp validate_programs(errors, %Module{programs: []}, _ms, _mi, _mb, _dt) do
    [{:no_programs_defined} | errors]
  end

  defp validate_programs(errors, %Module{} = ir, max_stack, max_insns, max_branches, debug_trace) do
    maps_by_id = Map.new(ir.maps, &{&1.id, &1})
    maps_by_name = Map.new(ir.maps, &{&1.name, &1})

    {errors, _seen_names, _seen_c_names} =
      Enum.reduce(ir.programs, {errors, MapSet.new(), MapSet.new()}, fn %Program{} = p,
                                                                        {errs, names, cnames} ->
        errs =
          if MapSet.member?(names, p.name),
            do: [{:duplicate_program_name, p.name} | errs],
            else: errs

        errs =
          if MapSet.member?(cnames, p.c_name),
            do: [{:duplicate_program_symbol, p.c_name} | errs],
            else: errs

        errs = validate_hook(errs, p)
        errs = validate_default_action(errs, p)
        errs = validate_program_meta(errs, p)
        errs = validate_ops(errs, p, p.ops, maps_by_id, maps_by_name)

        errs =
          validate_program_budgets(errs, p, ir, max_stack, max_insns, max_branches, debug_trace)

        {errs, MapSet.put(names, p.name), MapSet.put(cnames, p.c_name)}
      end)

    errors
  end

  defp validate_hook(errs, %Program{hook: :xdp}), do: errs
  defp validate_hook(errs, %Program{hook: {:tcx, dir}}) when dir in [:ingress, :egress], do: errs

  defp validate_hook(errs, %Program{hook: {:cgroup_skb, dir}})
       when dir in [:ingress, :egress],
       do: errs

  defp validate_hook(errs, %Program{name: name, hook: {:tracepoint, target}})
       when is_binary(target) do
    case String.split(target, "/") do
      [cat, tp] when cat != "" and tp != "" -> errs
      _ -> [{:invalid_tracepoint_target, name, target} | errs]
    end
  end

  defp validate_hook(errs, %Program{name: name, hook: hook}) do
    [{:invalid_hook, name, hook} | errs]
  end

  defp validate_program_meta(errs, %Program{name: name, meta: %{pids: pids}}) when pids != nil do
    cond do
      is_list(pids) and Enum.all?(pids, &(is_integer(&1) and &1 > 0)) ->
        errs

      true ->
        [{:invalid_pid_filter, name, pids} | errs]
    end
  end

  defp validate_program_meta(errs, _prog), do: errs

  defp validate_default_action(errs, %Program{hook: {:tracepoint, _}}), do: errs

  defp validate_default_action(errs, %Program{name: name, hook: :xdp, default_action: act}) do
    if act in @xdp_actions, do: errs, else: [{:invalid_action, name, :xdp, act} | errs]
  end

  defp validate_default_action(errs, %Program{name: name, hook: {:tcx, _}, default_action: act}) do
    if act in @tcx_actions, do: errs, else: [{:invalid_action, name, :tcx, act} | errs]
  end

  defp validate_default_action(errs, %Program{
         name: name,
         hook: {:cgroup_skb, _},
         default_action: act
       }) do
    if act in @cgroup_skb_actions,
      do: errs,
      else: [{:invalid_action, name, :cgroup_skb, act} | errs]
  end

  defp validate_default_action(errs, _), do: errs

  defp validate_ops(errs, %Program{} = prog, ops, maps_by_id, maps_by_name) do
    Enum.reduce(ops, errs, fn %Op{} = op, acc ->
      validate_op(acc, prog, op, maps_by_id, maps_by_name)
    end)
  end

  defp validate_op(errs, %Program{hook: {:tracepoint, _}, name: pname}, %Op{op: op}, _bi, _bn)
       when op in [
              :drop_invalid,
              :match_l4_port,
              :blocklist_lookup,
              :tls_sni,
              :tls_sni_c,
              :count_packets,
              :scope
            ] do
    [{:packet_op_in_tracepoint, pname, op} | errs]
  end

  defp validate_op(errs, %Program{hook: hook, name: pname}, %Op{op: :count_tracepoint}, _bi, _bn)
       when not is_tuple(hook) or elem(hook, 0) != :tracepoint do
    [{:tracepoint_op_in_packet_program, pname, :count_tracepoint} | errs]
  end

  defp validate_op(errs, prog, %Op{op: :drop_invalid, args: args}, bi, bn) do
    errs
    |> validate_optional_counter(prog.name, Map.get(args, :count), 0, bi, bn)
    |> validate_optional_stream(prog.name, Map.get(args, :emit), bi, bn)
  end

  defp validate_op(errs, prog, %Op{op: :match_l4_port, args: args}, bi, bn) do
    proto = Map.get(args, :proto)
    direction = Map.get(args, :direction, :dport)
    ports = Map.get(args, :ports, [])
    action = Map.get(args, :action, :drop)

    errs =
      if proto in [:udp, :tcp], do: errs, else: [{:invalid_l4_proto, prog.name, proto} | errs]

    errs =
      if direction in [:dport, :sport],
        do: errs,
        else: [{:invalid_port_direction, prog.name, direction} | errs]

    errs = validate_ports(errs, prog.name, ports)
    errs = validate_action(errs, prog, action)

    errs
    |> validate_optional_counter(prog.name, Map.get(args, :count), 0, bi, bn)
    |> validate_optional_stream(prog.name, Map.get(args, :emit), bi, bn)
  end

  defp validate_op(errs, prog, %Op{op: :blocklist_lookup, args: args}, bi, bn) do
    map_ref = Map.get(args, :map)
    field = Map.get(args, :field, :src)
    action = Map.get(args, :action, :drop)
    cidrs = Map.get(args, :validate_cidrs, [])

    errs =
      if field in [:src, :dst],
        do: errs,
        else: [{:invalid_ip_field, prog.name, field} | errs]

    errs = validate_action(errs, prog, action)
    errs = validate_blocklist_map(errs, prog.name, map_ref, bi, bn)

    errs =
      Enum.reduce(cidrs, errs, fn cidr, acc ->
        case Packet.parse_cidr(cidr) do
          {:ok, _} -> acc
          {:error, _} -> [{:invalid_cidr, prog.name, cidr} | acc]
        end
      end)

    errs
    |> validate_optional_counter(prog.name, Map.get(args, :count), 0, bi, bn)
    |> validate_optional_stream(prog.name, Map.get(args, :emit), bi, bn)
  end

  defp validate_op(errs, prog, %Op{op: :tls_sni, args: args}, bi, bn) do
    errs =
      case prog.hook do
        {:tcx, _} ->
          errs

        {:cgroup_skb, _} ->
          errs

        other ->
          [{:unsupported_hook_for_op, prog.name, :tls_sni, other, [:tcx, :cgroup_skb]} | errs]
      end

    map_ref = Map.get(args, :map)
    mode = Map.get(args, :mode, :blocklist)
    ech_action = Map.get(args, :ech_action, :pass)
    split_action = Map.get(args, :split_action, :pass)
    max_extensions = Map.get(args, :max_extensions, 16)
    flow_entries = Map.get(args, :flow_entries, 65_536)

    errs = validate_domain_lpm_map(errs, prog.name, map_ref, bi, bn)

    errs =
      if mode in [:blocklist, :allowlist],
        do: errs,
        else: [{:invalid_tls_sni_option, prog.name, :mode, mode} | errs]

    errs =
      if ech_action in [:pass, :drop],
        do: errs,
        else: [{:invalid_tls_sni_option, prog.name, :ech_action, ech_action} | errs]

    errs =
      if split_action in [:pass, :drop, :alert],
        do: errs,
        else: [{:invalid_tls_sni_option, prog.name, :split_action, split_action} | errs]

    errs =
      if is_integer(max_extensions) and max_extensions in 1..64,
        do: errs,
        else: [{:invalid_tls_sni_option, prog.name, :max_extensions, max_extensions} | errs]

    errs =
      if is_integer(flow_entries) and flow_entries >= 1,
        do: errs,
        else: [{:invalid_tls_sni_option, prog.name, :flow_entries, flow_entries} | errs]

    errs
    |> validate_optional_counter(prog.name, Map.get(args, :count), 0, bi, bn)
    |> validate_optional_stream(prog.name, Map.get(args, :emit), bi, bn)
  end

  defp validate_op(errs, prog, %Op{op: :tls_sni_c, args: args}, bi, bn) do
    errs =
      case prog.hook do
        {:tcx, _} ->
          errs

        {:cgroup_skb, _} ->
          errs

        other ->
          [{:unsupported_hook_for_op, prog.name, :tls_sni_c, other, [:tcx, :cgroup_skb]} | errs]
      end

    map_ref = Map.get(args, :map)
    mode = Map.get(args, :mode, :blocklist)
    ech_action = Map.get(args, :ech_action, :pass)
    split_action = Map.get(args, :split_action, :pass)
    tproxy_port = Map.get(args, :tproxy_port)
    max_extensions = Map.get(args, :max_extensions, 64)
    ipv6 = Map.get(args, :ipv6, true)
    vlan = Map.get(args, :vlan, true)
    flow_entries = Map.get(args, :flow_entries, 65_536)

    errs = validate_domain_lpm_map(errs, prog.name, map_ref, bi, bn)

    errs =
      if mode in [:blocklist, :allowlist],
        do: errs,
        else: [{:invalid_tls_sni_option, prog.name, :mode, mode} | errs]

    errs =
      if ech_action in [:pass, :drop],
        do: errs,
        else: [{:invalid_tls_sni_option, prog.name, :ech_action, ech_action} | errs]

    valid_split? =
      case split_action do
        a when a in [:pass, :drop, :alert, :tproxy] -> true
        {:tproxy, p} when is_integer(p) and p in 1..65_535 -> true
        _ -> false
      end

    errs =
      if valid_split?,
        do: errs,
        else: [{:invalid_tls_sni_option, prog.name, :split_action, split_action} | errs]

    errs =
      if is_nil(tproxy_port) or (is_integer(tproxy_port) and tproxy_port in 1..65_535),
        do: errs,
        else: [{:invalid_tls_sni_option, prog.name, :tproxy_port, tproxy_port} | errs]

    errs =
      if is_integer(max_extensions) and max_extensions in 1..64,
        do: errs,
        else: [{:invalid_tls_sni_option, prog.name, :max_extensions, max_extensions} | errs]

    errs =
      if is_boolean(ipv6),
        do: errs,
        else: [{:invalid_tls_sni_option, prog.name, :ipv6, ipv6} | errs]

    errs =
      if is_boolean(vlan),
        do: errs,
        else: [{:invalid_tls_sni_option, prog.name, :vlan, vlan} | errs]

    errs =
      if is_integer(flow_entries) and flow_entries >= 1,
        do: errs,
        else: [{:invalid_tls_sni_option, prog.name, :flow_entries, flow_entries} | errs]

    errs
    |> validate_optional_counter(prog.name, Map.get(args, :count), 0, bi, bn)
    |> validate_optional_stream(prog.name, Map.get(args, :emit), bi, bn)
  end

  defp validate_op(errs, prog, %Op{op: :inline_c, args: args}, _bi, _bn) do
    case Map.get(args, :code) do
      code when is_binary(code) -> errs
      other -> [{:invalid_inline_c, prog.name, {:expected_binary_code, other}} | errs]
    end
  end

  defp validate_op(errs, prog, %Op{op: :count_packets, args: args}, bi, bn) do
    map_ref = Map.get(args, :map)
    slot = Map.get(args, :slot, 0)
    bytes = Map.get(args, :bytes, false)
    byte_slot = Map.get(args, :byte_slot, 1)

    errs = validate_counter_map(errs, prog.name, map_ref, slot, bi, bn)

    if bytes do
      validate_counter_map(errs, prog.name, map_ref, byte_slot, bi, bn)
    else
      errs
    end
  end

  defp validate_op(errs, prog, %Op{op: :count_tracepoint, args: args}, bi, bn) do
    map_ref = Map.get(args, :map)
    slot = Map.get(args, :slot, 0)
    validate_counter_map(errs, prog.name, map_ref, slot, bi, bn)
  end

  defp validate_op(errs, prog, %Op{op: :emit_ringbuf, args: args}, bi, bn) do
    stream_ref = Map.get(args, :stream)
    every = Map.get(args, :every, 1)

    errs =
      if is_integer(every) and every >= 1 do
        errs
      else
        [{:invalid_sample_every, prog.name, every} | errs]
      end

    validate_stream_map(errs, prog.name, stream_ref, bi, bn)
  end

  defp validate_op(errs, prog, %Op{op: :scope, args: args}, bi, bn) do
    proto = Map.get(args, :proto, :any)
    match_dir = Map.get(args, :match, :dport)
    ports = Map.get(args, :ports)
    inner_ops = Map.get(args, :ops, [])

    errs =
      if proto in [:tcp, :udp, :any],
        do: errs,
        else: [{:invalid_scope_proto, prog.name, proto} | errs]

    errs =
      if match_dir in [:dport, :sport, :either],
        do: errs,
        else: [{:invalid_scope_match, prog.name, match_dir} | errs]

    errs =
      cond do
        is_nil(ports) and proto in [:tcp, :udp] -> errs
        is_nil(ports) -> [{:empty_ports, prog.name} | errs]
        true -> validate_ports(errs, prog.name, ports)
      end

    if is_list(inner_ops) and Enum.all?(inner_ops, &match?(%Op{}, &1)) do
      validate_ops(errs, prog, inner_ops, bi, bn)
    else
      [{:invalid_scope_ops, prog.name, inner_ops} | errs]
    end
  end

  defp validate_op(errs, prog, %Op{op: :alloc_stack, args: args}, _bi, _bn) do
    bytes = Map.get(args, :bytes, 0)

    if is_integer(bytes) and bytes >= 0 do
      errs
    else
      [{:invalid_stack_alloc, prog.name, bytes} | errs]
    end
  end

  defp validate_op(errs, prog, %Op{op: :return, args: args}, _bi, _bn) do
    validate_action(errs, prog, Map.get(args, :action))
  end

  defp validate_op(errs, prog, %Op{op: op}, _bi, _bn) do
    [{:unknown_op, prog.name, op} | errs]
  end

  defp validate_ports(errs, pname, []) do
    [{:empty_ports, pname} | errs]
  end

  defp validate_ports(errs, pname, ports) when is_list(ports) do
    Enum.reduce(ports, errs, fn
      p, acc when is_integer(p) and p in 1..65_535 -> acc
      bad, acc -> [{:invalid_port, pname, bad} | acc]
    end)
  end

  defp validate_ports(errs, pname, other) do
    [{:invalid_port, pname, other} | errs]
  end

  defp validate_action(errs, %Program{hook: {:tracepoint, _}}, _action), do: errs

  defp validate_action(errs, %Program{name: pname, hook: :xdp}, action) do
    if action in @xdp_actions, do: errs, else: [{:invalid_action, pname, :xdp, action} | errs]
  end

  defp validate_action(errs, %Program{name: pname, hook: {:tcx, _}}, action) do
    if action in @tcx_actions, do: errs, else: [{:invalid_action, pname, :tcx, action} | errs]
  end

  defp validate_action(errs, %Program{name: pname, hook: {:cgroup_skb, _}}, action) do
    if action in @cgroup_skb_actions,
      do: errs,
      else: [{:invalid_action, pname, :cgroup_skb, action} | errs]
  end

  defp validate_action(errs, _prog, _action), do: errs

  defp validate_optional_counter(errs, _pname, nil, _slot, _bi, _bn), do: errs

  defp validate_optional_counter(errs, pname, ref, slot, bi, bn) do
    validate_counter_map(errs, pname, ref, slot, bi, bn)
  end

  defp validate_counter_map(errs, pname, ref, slot, bi, bn) do
    case fetch_map(ref, bi, bn) do
      nil ->
        [{:unknown_map, pname, ref} | errs]

      %MapDef{kind: kind, key_size: ks, value_size: vs, max_entries: max_e} ->
        errs =
          if kind in [:percpu_array, :array],
            do: errs,
            else: [{:incompatible_map_kind, pname, ref, kind, [:percpu_array, :array]} | errs]

        errs =
          if ks == 4 and vs == 8,
            do: errs,
            else: [{:incompatible_map_sizes, pname, ref, {ks, vs}, {4, 8}} | errs]

        if is_integer(slot) and slot >= 0 and slot < max_e do
          errs
        else
          [{:counter_slot_out_of_bounds, pname, ref, slot, max_e} | errs]
        end
    end
  end

  defp validate_blocklist_map(errs, pname, ref, bi, bn) do
    case fetch_map(ref, bi, bn) do
      nil ->
        [{:unknown_map, pname, ref} | errs]

      %MapDef{kind: :lpm_trie, key_size: ks} ->
        if ks == 8,
          do: errs,
          else: [{:incompatible_map_sizes, pname, ref, {ks, :any}, {8, :any}} | errs]

      %MapDef{kind: kind, key_size: ks} when kind in [:hash, :lru_hash] ->
        if ks == 4,
          do: errs,
          else: [{:incompatible_map_sizes, pname, ref, {ks, :any}, {4, :any}} | errs]

      %MapDef{kind: kind} ->
        [{:incompatible_map_kind, pname, ref, kind, [:hash, :lru_hash, :lpm_trie]} | errs]
    end
  end

  defp validate_domain_lpm_map(errs, pname, ref, bi, bn) do
    case fetch_map(ref, bi, bn) do
      nil ->
        [{:unknown_map, pname, ref} | errs]

      %MapDef{kind: :lpm_trie, key_size: ks, value_size: vs} ->
        if ks == 260 and vs >= 4 do
          errs
        else
          [{:incompatible_map_sizes, pname, ref, {ks, vs}, {260, 4}} | errs]
        end

      %MapDef{kind: kind} ->
        [{:incompatible_map_kind, pname, ref, kind, [:lpm_trie]} | errs]
    end
  end

  defp validate_optional_stream(errs, _pname, nil, _bi, _bn), do: errs

  defp validate_optional_stream(errs, pname, ref, bi, bn) do
    validate_stream_map(errs, pname, ref, bi, bn)
  end

  defp validate_stream_map(errs, pname, ref, bi, bn) do
    case fetch_map(ref, bi, bn) do
      nil ->
        [{:unknown_map, pname, ref} | errs]

      %MapDef{kind: :ringbuf, name: rb_name} ->
        drop_name = drop_counter_name(rb_name)

        if Map.has_key?(bn, drop_name) do
          errs
        else
          [{:missing_ringbuf_drop_counter, pname, drop_name} | errs]
        end

      %MapDef{kind: kind} ->
        [{:incompatible_map_kind, pname, ref, kind, [:ringbuf]} | errs]
    end
  end

  defp validate_program_budgets(errs, prog, ir, max_stack, max_insns, max_branches, debug_trace) do
    sb = stack_bytes(prog, ir, debug_trace: debug_trace)
    budget = estimate_budget(prog, ir, debug_trace: debug_trace)

    errs =
      if sb > max_stack do
        [{:stack_limit_exceeded, prog.name, sb, max_stack} | errs]
      else
        errs
      end

    errs =
      if budget.instructions > max_insns do
        [{:instruction_budget_exceeded, prog.name, budget.instructions, max_insns} | errs]
      else
        errs
      end

    if budget.branches > max_branches do
      [{:branch_budget_exceeded, prog.name, budget.branches, max_branches} | errs]
    else
      errs
    end
  end

  defp validate_debug_sample(errs, %{debug_trace: true, debug_sample: sample}) do
    if is_integer(sample) and sample >= 1 do
      errs
    else
      [{:invalid_debug_sample, sample} | errs]
    end
  end

  defp validate_debug_sample(errs, _meta), do: errs

  defp fetch_map(ref, maps_by_id, maps_by_name) when is_atom(ref) do
    Map.get(maps_by_id, ref) || Map.get(maps_by_name, Atom.to_string(ref))
  end

  defp fetch_map(ref, maps_by_id, maps_by_name) when is_binary(ref) do
    Map.get(maps_by_name, ref) ||
      Enum.find_value(maps_by_id, fn {_id, m} -> if m.name == ref, do: m end)
  end

  defp fetch_map(_ref, _bi, _bn), do: nil

  defp estimate_op_cost(%Op{op: op, args: args}, debug_trace) do
    {base_i, base_b} =
      case op do
        :drop_invalid ->
          {8, 3}

        :match_l4_port ->
          nports = length(Map.get(args, :ports, []))
          {10 + nports * 2, 3 + nports}

        :blocklist_lookup ->
          {16, 3}

        :tls_sni ->
          max_ext = Map.get(args, :max_extensions, 16)
          {120 + max_ext * 12, 24 + max_ext * 3}

        :tls_sni_c ->
          {64, 8}

        :inline_c ->
          {16, 2}

        :count_packets ->
          if Map.get(args, :bytes, false), do: {24, 2}, else: {12, 1}

        :count_tracepoint ->
          {12, 1}

        :emit_ringbuf ->
          every = Map.get(args, :every, 1)
          sample_i = if every > 1, do: 14, else: 0
          sample_b = if every > 1, do: 2, else: 0
          {34 + sample_i, 3 + sample_b}

        :scope ->
          ports = Map.get(args, :ports) || []
          match_dir = Map.get(args, :match, :dport)
          nports = if is_list(ports), do: length(ports), else: 0
          port_mult = if match_dir == :either, do: 2, else: 1
          guard_i = 8 + nports * 2 * port_mult
          guard_b = 3 + nports * port_mult

          inner_ops = Map.get(args, :ops, [])

          {inner_i, inner_b} =
            if is_list(inner_ops) do
              Enum.reduce(inner_ops, {0, 0}, fn inner_op, {ai, ab} ->
                {oi, ob} = estimate_op_cost(inner_op, debug_trace)
                {ai + oi, ab + ob}
              end)
            else
              {0, 0}
            end

          {guard_i + inner_i, guard_b + inner_b}

        :alloc_stack ->
          {0, 0}

        :return ->
          {2, 0}

        _ ->
          {4, 1}
      end

    {ci, cb} = if Map.get(args, :count) != nil, do: {12, 1}, else: {0, 0}
    {ei, eb} = if Map.get(args, :emit) != nil, do: {34, 3}, else: {0, 0}
    {di, db} = if debug_trace and op not in [:alloc_stack, :scope], do: {38, 4}, else: {0, 0}

    {base_i + ci + ei + di, base_b + cb + eb + db}
  end

  defp maybe_append(list, true, item), do: list ++ [item]
  defp maybe_append(list, false, _item), do: list

  defp align_up_8(0), do: 0

  defp align_up_8(n) do
    r = rem(n, 8)
    if r == 0, do: n, else: n + (8 - r)
  end
end
