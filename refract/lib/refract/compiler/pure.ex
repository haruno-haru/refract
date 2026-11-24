defmodule Refract.Compiler.Pure do
  @moduledoc """
  Zero-clang pure-Elixir eBPF ISA v3 + ELF64 + `.BTF` + `.BTF.ext` compiler.

  Emits standards-compliant little-endian ELF64 (`EM_BPF`, `ELFDATA2LSB`)
  relocatable objects containing:

    * One or more executable program sections (`xdp`, `tcx/ingress`,
      `tcx/egress`, `tracepoint/<category>/<name>`)
    * `license` section (without a leading dot, matching libbpf requirements)
    * Optional `.maps` section and `.rel<sec>` `R_BPF_64_64` relocations
    * Valid `.BTF` type graph (BTF-defined maps including `LPM_TRIE` with
      `BPF_F_NO_PREALLOC` and `RINGBUF` without `key`/`value`,
      `DATASEC(".maps")`, per-program `FUNC` + `FUNC_PROTO`) and `.BTF.ext`
      `func_info` records so `libbpf 1.5.0` and the Linux kernel load all
      programs and shared maps cleanly.

  Supports both low-level instruction specifications (`compile/1`,
  `compile_timed/1`, `xdp_packet_counter/1`, `xdp_percpu_packet_counter/1`,
  `xdp_return/1`) and high-level fused `%Refract.IR.Module{}` compilation
  (`compile_ir/1`, `compile_ir/2`, `compile_ir!/1`, `compile_ir!/2`).
  """

  @behaviour Refract.Compiler

  import Bitwise

  alias Refract.IR
  alias Refract.IR.MapDef
  alias Refract.IR.Op
  alias Refract.IR.Program
  alias Refract.Packet

  # ELF64 constants
  @et_rel 1
  @em_bpf 247
  @sht_progbits 1
  @sht_symtab 2
  @sht_strtab 3
  @sht_rel 9
  @shf_write 0x1
  @shf_alloc 0x2
  @shf_execinstr 0x4
  @shf_info_link 0x40
  @r_bpf_64_64 1

  # ELF symbol binding/type
  @stb_global 1
  @stt_object 1
  @stt_func 2

  # BTF constants
  @btf_magic 0xEB9F
  @btf_kind_int 1
  @btf_kind_ptr 2
  @btf_kind_array 3
  @btf_kind_struct 4
  @btf_kind_func 12
  @btf_kind_func_proto 13
  @btf_kind_var 14
  @btf_kind_datasec 15
  @btf_int_signed 1
  @btf_func_global 1
  @btf_var_global_allocated 1

  # Linux UAPI packet context field offsets (<uapi/linux/bpf.h>)
  @xdp_data_off 0
  @xdp_data_end_off 4
  @skb_len_off 0
  @skb_data_off 76
  @skb_data_end_off 80

  # Fused parser bitmask flags stored in callee-saved r9
  @flag_eth_ok 0x01
  @flag_ipv4_ok 0x02
  @flag_l4_ok 0x04
  @flag_ipv4_invalid 0x08
  @flag_debug_active 0x10

  # Stack slots (negative offsets from r10, all initialized before any read)
  # [-8 .. -1]: 8B lookup key scratch ([-4..-1] for u32 key, [-8..-1] for LPM key)
  # [-12 .. -9]: ipv4_src (4B big-endian wire bytes)
  # [-16 .. -13]: ipv4_dst (4B big-endian wire bytes)
  # [-18 .. -17]: l4_sport (2B big-endian wire bytes)
  # [-20 .. -19]: l4_dport (2B big-endian wire bytes)
  # [-24 .. -21]: saved parser flags (r9) during scratch-map operations
  @slot_ipv4_src -12
  @slot_ipv4_dst -16
  @slot_l4_sport -18
  @slot_l4_dport -20
  @slot_saved_flags -24

  # TLS SNI per-CPU scratch layout (2304 bytes in "__refract_sni_scratch")
  @sni_lpm_prefix_off 0
  @sni_lpm_data_off 4
  @sni_flow_key_off 260
  @sni_flow_val_off 272
  @sni_trunc_off 276
  @sni_tmp_off 280
  @sni_buf_off 288
  @sni_max_copy 1536

  # Map type IDs from <linux/bpf.h>
  @map_types %{
    hash: 1,
    array: 2,
    prog_array: 3,
    perf_event_array: 4,
    percpu_hash: 5,
    percpu_array: 6,
    lru_hash: 9,
    lpm_trie: 11,
    ringbuf: 27
  }

  # Helper IDs from <linux/bpf.h>
  @helpers %{
    map_lookup_elem: 1,
    map_update_elem: 2,
    map_delete_elem: 3,
    ktime_get_ns: 5,
    get_current_pid_tgid: 14,
    skb_load_bytes: 26,
    ringbuf_reserve: 131,
    ringbuf_submit: 132,
    ringbuf_discard: 133
  }

  @registers %{
    r0: 0,
    r1: 1,
    r2: 2,
    r3: 3,
    r4: 4,
    r5: 5,
    r6: 6,
    r7: 7,
    r8: 8,
    r9: 9,
    r10: 10
  }

  # ==================== Low-Level Spec Compilation (Backwards-Compatible) ====================

  @doc """
  Compiles a low-level program specification map into a valid ELF64 eBPF binary.

  Specification keys:
    * `:section` - ELF section name (default `"xdp"`)
    * `:name` - program function name (default `"xdp_prog"`)
    * `:license` - license string (default `"GPL"`)
    * `:maps` - list of map specs
    * `:instructions` - list of eBPF instructions and `{:label, atom}` markers
  """
  def compile(spec) when is_map(spec) do
    case compile_timed(spec) do
      {:ok, elf, _elapsed_us} -> {:ok, elf}
      {:error, _} = err -> err
    end
  end

  @doc """
  Compiles a low-level program specification map and returns
  `{:ok, elf_bin, elapsed_us}`.
  """
  def compile_timed(spec) when is_map(spec) do
    t0 = System.monotonic_time(:microsecond)
    section = Map.get(spec, :section, "xdp")
    prog_name = Map.get(spec, :name, "xdp_prog")
    license = Map.get(spec, :license, "GPL")
    maps = Map.get(spec, :maps, [])
    instructions = Map.fetch!(spec, :instructions)

    with {:ok, code_bin, map_relocs, _source_map} <- assemble(instructions, maps) do
      progs = [%{section: section, name: prog_name, code_bin: code_bin, relocs: map_relocs}]
      elf = build_elf_multi(progs, license, maps)
      elapsed_us = System.monotonic_time(:microsecond) - t0
      {:ok, elf, elapsed_us}
    end
  end

  # ==================== High-Level IR Compilation ====================

  @doc """
  Compiles a `%Refract.IR.Module{}` (multi-program, multi-map, fused packet
  parser, static safety checked) into a little-endian `bpfel` ELF64 object.

  Options:
    * `:debug_trace` - when `true`, injects `"__refract_debug_rb"` and
      `"__refract_rb_drops___refract_debug_rb"` and emits per-plug trace events
      (default `false`)
    * `:sample` - debug trace sampling interval (`>= 1`, default `1`)
    * `:ringbuf_kb` - debug RingBuf size in KiB (default `256`)
    * `:max_stack_bytes` - stack limit override (default `512`)
    * `:max_instructions` - instruction budget override (default `4096`)
    * `:max_branches` - branch budget override (default `512`)

  Returns `{:ok, %{elf: bin, ir: ir, source_map: map, insn_counts: map, stack_bytes: map, elapsed_us: int}}`.
  """
  @impl Refract.Compiler
  def compile_ir(%IR.Module{} = ir_module, opts \\ []) when is_list(opts) do
    t0 = System.monotonic_time(:microsecond)

    with :ok <- ensure_pure_compatible(ir_module) do
      debug_trace = Keyword.get(opts, :debug_trace, Map.get(ir_module.meta, :debug_trace, false))

      prepared_ir =
        if debug_trace do
          IR.with_debug_trace(ir_module, opts)
        else
          IR.normalize(ir_module)
        end

      with {:ok, valid_ir} <-
             IR.validate(prepared_ir, Keyword.put(opts, :debug_trace, debug_trace)) do
        map_specs = Enum.map(valid_ir.maps, &ir_map_to_spec/1)
        maps_by_id = Map.new(valid_ir.maps, &{&1.id, &1})
        maps_by_name = Map.new(valid_ir.maps, &{&1.name, &1})
        debug_sample = Map.get(valid_ir.meta, :debug_sample, 1)

        lower_ctx = %{
          ir: valid_ir,
          maps_by_id: maps_by_id,
          maps_by_name: maps_by_name,
          debug_trace: debug_trace,
          debug_sample: debug_sample
        }

        compile_programs(valid_ir, map_specs, lower_ctx, t0)
      end
    end
  end

  defp ensure_pure_compatible(%IR.Module{} = ir) do
    all_ops = Enum.flat_map(ir.programs, &IR.flatten_ops(&1.ops))
    has_tls_sni_c? = Enum.any?(all_ops, &(&1.op == :tls_sni_c))
    has_inline_c? = Enum.any?(all_ops, &(&1.op == :inline_c))
    has_preamble? = ir.c_preamble != []
    has_globals? = ir.globals != []

    cond do
      has_tls_sni_c? ->
        {:error,
         "RefractC.Plugs.TLSSNI requires :refract_c; switch 'use Refract' to 'use RefractC'"}

      has_inline_c? or has_preamble? or has_globals? ->
        {:error,
         "~BPFC / c_preamble / global / RefractC.Plugs.TLSSNI requires :refract_c; switch 'use Refract' to 'use RefractC'"}

      true ->
        :ok
    end
  end

  @doc """
  Like `compile_ir/2`, raising `ArgumentError` on validation or compilation
  failure.
  """
  def compile_ir!(%IR.Module{} = ir_module, opts \\ []) do
    case compile_ir(ir_module, opts) do
      {:ok, result} ->
        result

      {:error, errors} when is_list(errors) ->
        msg = errors |> Enum.map(&IR.format_error/1) |> Enum.join("\n  - ")
        raise ArgumentError, "Refract IR compilation failed:\n  - " <> msg

      {:error, reason} ->
        raise ArgumentError, "Refract IR compilation failed: #{inspect(reason)}"
    end
  end

  defp compile_programs(valid_ir, map_specs, lower_ctx, t0) do
    init_acc = %{
      compiled: [],
      source_map: %{},
      insn_counts: %{},
      stack_bytes: %{},
      next_sampler_slot: 0
    }

    res =
      Enum.reduce_while(valid_ir.programs, {:ok, init_acc}, fn %Program{} = prog, {:ok, acc} ->
        {insns, next_sampler_slot} =
          lower_program(prog, lower_ctx, acc.next_sampler_slot)

        case assemble(insns, map_specs) do
          {:ok, code_bin, relocs, prog_sm} ->
            insn_count = div(byte_size(code_bin), 8)
            sb = IR.stack_bytes(prog, valid_ir, debug_trace: lower_ctx.debug_trace)

            entry = %{
              section: prog.section,
              name: prog.c_name,
              code_bin: code_bin,
              relocs: relocs
            }

            updated = %{
              acc
              | compiled: [entry | acc.compiled],
                source_map: Map.put(acc.source_map, prog.c_name, prog_sm),
                insn_counts: Map.put(acc.insn_counts, prog.name, insn_count),
                stack_bytes: Map.put(acc.stack_bytes, prog.name, sb),
                next_sampler_slot: next_sampler_slot
            }

            {:cont, {:ok, updated}}

          {:error, _} = err ->
            {:halt, err}
        end
      end)

    case res do
      {:error, _} = err ->
        err

      {:ok, acc} ->
        elf = build_elf_multi(Enum.reverse(acc.compiled), valid_ir.license, map_specs)
        elapsed_us = System.monotonic_time(:microsecond) - t0

        result = %{
          elf: elf,
          ir: valid_ir,
          source_map: acc.source_map,
          insn_counts: acc.insn_counts,
          stack_bytes: acc.stack_bytes,
          elapsed_us: elapsed_us
        }

        result =
          if lower_ctx.debug_trace do
            Map.merge(result, %{
              debug_stream: IR.debug_ringbuf_name(),
              debug_drop_counter: IR.debug_drop_counter_name()
            })
          else
            result
          end

        {:ok, result}
    end
  end

  defp ir_map_to_spec(%MapDef{} = m) do
    %{
      name: m.name,
      type: m.kind,
      max_entries: m.max_entries,
      key_type: m.key_type,
      value_type: m.value_type,
      map_flags: m.map_flags
    }
  end

  # ==================== Fused IR -> Verifier-Safe eBPF Lowering ====================

  defp lower_program(%Program{} = prog, ctx, sampler_slot0) do
    hdrs = IR.analyze_headers(prog, debug_trace: ctx.debug_trace)

    st0 = %{
      prog: prog,
      hdrs: hdrs,
      ctx: ctx,
      next_lbl: 0,
      next_sampler_slot: sampler_slot0
    }

    {prologue_insns, st} = lower_prologue(st0)

    {body_chunks, st} =
      Enum.reduce(prog.ops, {[], st}, fn %Op{} = op, {chunks, st_acc} ->
        {op_insns, st_next} = lower_op(op, st_acc)
        {[op_insns | chunks], st_next}
      end)

    {epilogue_insns, st} = lower_epilogue(st)

    all_insns =
      [prologue_insns | Enum.reverse(body_chunks)]
      |> Kernel.++([epilogue_insns])
      |> List.flatten()

    {all_insns, st.next_sampler_slot}
  end

  defp lower_prologue(%{prog: %Program{hook: {:tracepoint, _}} = prog, ctx: ctx} = st) do
    src_tag =
      {:src,
       %{plug: nil, plug_id: 0, op: :prologue, file: nil, line: nil, desc: "tracepoint prologue"}}

    {pid_filter_insns, st} =
      if IR.pid_filter_enabled?(prog) do
        {pid_ok_lbl, st} = fresh_label(st, :pid_filter_ok)

        insns = [
          {:call, :get_current_pid_tgid},
          {:rsh64, :r0, 32},
          {:stx_mem, :w, :r10, :r0, -4},
          {:mov64, :r2, :r10},
          {:add64, :r2, -4},
          {:ld_map_fd, :r1, IR.pid_filter_map_name()},
          {:call, :map_lookup_elem},
          {:jne64, :r0, 0, pid_ok_lbl},
          {:mov32, :r0, 0},
          :exit,
          {:label, pid_ok_lbl}
        ]

        {insns, st}
      else
        {[], st}
      end

    if ctx.debug_trace do
      {sample_insns, st} = lower_debug_sample_init(st)
      {[src_tag, {:mov64, :r6, :r1}] ++ pid_filter_insns ++ [{:mov64, :r9, 0} | sample_insns], st}
    else
      {[src_tag, {:mov64, :r6, :r1}] ++ pid_filter_insns, st}
    end
  end

  defp lower_prologue(%{prog: prog, hdrs: hdrs, ctx: ctx} = st) do
    src_tag =
      {:src,
       %{
         plug: nil,
         plug_id: 0,
         op: :prologue,
         file: nil,
         line: nil,
         desc: "fused packet header parse prologue (#{hdrs.max_level})"
       }}

    needs_ctx = hdrs.max_level != :none or hdrs.needs_pkt_len or ctx.debug_trace

    if not needs_ctx do
      {[src_tag], st}
    else
      {data_off, data_end_off} = ctx_offsets(prog.hook)

      ctx_load = [
        src_tag,
        {:mov64, :r6, :r1},
        {:ldx_mem, :w, :r7, :r6, data_off},
        {:ldx_mem, :w, :r8, :r6, data_end_off}
      ]

      flags_init =
        if hdrs.max_level != :none or ctx.debug_trace do
          [{:mov64, :r9, 0}]
        else
          []
        end

      # Always zero-initialize stack header cache before any branch so the
      # Linux verifier never sees an uninitialized stack slot on non-IPv4/L4 paths.
      cache_init =
        if hdrs.needs_header_cache do
          [
            {:st_mem, :dw, :r10, -16, 0},
            {:st_mem, :dw, :r10, -24, 0}
          ]
        else
          []
        end

      {sample_insns, st} =
        if ctx.debug_trace do
          lower_debug_sample_init(st)
        else
          {[], st}
        end

      {parse_insns, st} = lower_fused_parser(st)

      {ctx_load ++ flags_init ++ cache_init ++ sample_insns ++ parse_insns, st}
    end
  end

  defp lower_debug_sample_init(%{ctx: %{debug_sample: sample}} = st) when sample <= 1 do
    {[{:or64, :r9, @flag_debug_active}], st}
  end

  defp lower_debug_sample_init(%{ctx: %{debug_sample: sample}} = st) do
    {slot, st} = alloc_sampler_slot(st)
    {skip_lbl, st} = fresh_label(st, :dbg_sample_skip)
    {mod_insns, st} = emit_sample_check(slot, sample, skip_lbl, st)
    {mod_insns ++ [{:or64, :r9, @flag_debug_active}, {:label, skip_lbl}], st}
  end

  defp lower_fused_parser(%{hdrs: %{max_level: :none}} = st), do: {[], st}

  defp lower_fused_parser(
         %{prog: %Program{hook: {:cgroup_skb, _}}, hdrs: %{max_level: :eth}} = st
       ),
       do: {[], st}

  defp lower_fused_parser(%{hdrs: %{max_level: :eth}} = st) do
    {done_lbl, st} = fresh_label(st, :parse_done)

    insns = [
      {:mov64, :r1, :r7},
      {:add64, :r1, 14},
      {:jgt64, :r1, :r8, done_lbl},
      {:or64, :r9, @flag_eth_ok},
      {:label, done_lbl}
    ]

    {insns, st}
  end

  defp lower_fused_parser(%{prog: %Program{hook: {:cgroup_skb, _}}, hdrs: hdrs} = st)
       when hdrs.max_level in [:ipv4, :l4] do
    {done_lbl, st} = fresh_label(st, :parse_done)
    {invalid_lbl, st} = fresh_label(st, :parse_ipv4_invalid)

    # cgroup_skb skb->data points directly to L3 IP header (no 14-byte Ethernet header).
    # Pass IPv6 (version == 6) untouched without marking @flag_ipv4_invalid.
    ipv4_checks = [
      {:mov64, :r1, :r7},
      {:add64, :r1, 1},
      {:jgt64, :r1, :r8, invalid_lbl},
      {:ldx_mem, :b, :r3, :r7, 0},
      {:mov64, :r1, :r3},
      {:rsh64, :r1, 4},
      {:jeq64, :r1, 6, done_lbl},
      {:jne64, :r1, 4, invalid_lbl},
      {:mov64, :r1, :r7},
      {:add64, :r1, 20},
      {:jgt64, :r1, :r8, invalid_lbl},
      {:and64, :r3, 0x0F},
      {:jlt64, :r3, 5, invalid_lbl}
    ]

    cache_ips =
      if hdrs.needs_header_cache do
        [
          {:ldx_mem, :w, :r1, :r7, 12},
          {:stx_mem, :w, :r10, :r1, @slot_ipv4_src},
          {:ldx_mem, :w, :r1, :r7, 16},
          {:stx_mem, :w, :r10, :r1, @slot_ipv4_dst}
        ]
      else
        []
      end

    proto_and_flag = [
      {:ldx_mem, :b, :r4, :r7, 9},
      {:mov64, :r1, :r4},
      {:lsh64, :r1, 8},
      {:or64, :r9, :r1},
      {:or64, :r9, @flag_ipv4_ok}
    ]

    {l4_insns, st} =
      if hdrs.max_level == :l4 do
        {l4_lbl, st} = fresh_label(st, :parse_l4)

        insns = [
          {:jeq64, :r4, 17, l4_lbl},
          {:jne64, :r4, 6, done_lbl},
          {:label, l4_lbl},
          {:lsh64, :r3, 2},
          {:mov64, :r1, :r7},
          {:add64, :r1, :r3},
          {:mov64, :r2, :r1},
          {:add64, :r2, 4},
          {:jgt64, :r2, :r8, done_lbl},
          {:ldx_mem, :h, :r2, :r1, 0},
          {:stx_mem, :h, :r10, :r2, @slot_l4_sport},
          {:ldx_mem, :h, :r2, :r1, 2},
          {:stx_mem, :h, :r10, :r2, @slot_l4_dport},
          {:or64, :r9, @flag_l4_ok}
        ]

        {insns, st}
      else
        {[], st}
      end

    tail = [
      {:ja, done_lbl},
      {:label, invalid_lbl},
      {:or64, :r9, @flag_ipv4_invalid},
      {:label, done_lbl}
    ]

    {ipv4_checks ++ cache_ips ++ proto_and_flag ++ l4_insns ++ tail, st}
  end

  defp lower_fused_parser(%{hdrs: hdrs} = st) when hdrs.max_level in [:ipv4, :l4] do
    {done_lbl, st} = fresh_label(st, :parse_done)
    {invalid_lbl, st} = fresh_label(st, :parse_ipv4_invalid)

    eth_and_ipv4_checks = [
      {:mov64, :r1, :r7},
      {:add64, :r1, 14},
      {:jgt64, :r1, :r8, done_lbl},
      {:or64, :r9, @flag_eth_ok},
      {:ldx_mem, :h, :r1, :r7, 12},
      {:jne64, :r1, htons(0x0800), done_lbl},
      {:mov64, :r1, :r7},
      {:add64, :r1, 34},
      {:jgt64, :r1, :r8, invalid_lbl},
      {:ldx_mem, :b, :r3, :r7, 14},
      {:and64, :r3, 0x0F},
      {:jlt64, :r3, 5, invalid_lbl}
    ]

    cache_ips =
      if hdrs.needs_header_cache do
        [
          {:ldx_mem, :w, :r1, :r7, 26},
          {:stx_mem, :w, :r10, :r1, @slot_ipv4_src},
          {:ldx_mem, :w, :r1, :r7, 30},
          {:stx_mem, :w, :r10, :r1, @slot_ipv4_dst}
        ]
      else
        []
      end

    proto_and_flag = [
      {:ldx_mem, :b, :r4, :r7, 23},
      {:mov64, :r1, :r4},
      {:lsh64, :r1, 8},
      {:or64, :r9, :r1},
      {:or64, :r9, @flag_ipv4_ok}
    ]

    {l4_insns, st} =
      if hdrs.max_level == :l4 do
        {l4_lbl, st} = fresh_label(st, :parse_l4)

        insns = [
          {:jeq64, :r4, 17, l4_lbl},
          {:jne64, :r4, 6, done_lbl},
          {:label, l4_lbl},
          {:lsh64, :r3, 2},
          {:mov64, :r1, :r7},
          {:add64, :r1, 14},
          {:add64, :r1, :r3},
          {:mov64, :r2, :r1},
          {:add64, :r2, 4},
          {:jgt64, :r2, :r8, done_lbl},
          {:ldx_mem, :h, :r2, :r1, 0},
          {:stx_mem, :h, :r10, :r2, @slot_l4_sport},
          {:ldx_mem, :h, :r2, :r1, 2},
          {:stx_mem, :h, :r10, :r2, @slot_l4_dport},
          {:or64, :r9, @flag_l4_ok}
        ]

        {insns, st}
      else
        {[], st}
      end

    tail = [
      {:ja, done_lbl},
      {:label, invalid_lbl},
      {:or64, :r9, @flag_ipv4_invalid},
      {:label, done_lbl}
    ]

    {eth_and_ipv4_checks ++ cache_ips ++ proto_and_flag ++ l4_insns ++ tail, st}
  end

  defp lower_op(%Op{op: :alloc_stack}, st), do: {[], st}

  defp lower_op(%Op{op: :drop_invalid, args: args} = op, st) do
    {hit_lbl, st} = fresh_label(st, :drop_invalid_hit)
    {cont_lbl, st} = fresh_label(st, :drop_invalid_cont)

    {hit_side_effects, st} = emit_match_side_effects(op, args, :drop, st)
    {cont_dbg, st} = maybe_emit_debug_trace(op, :cont, st)

    eth_check =
      if match?({:cgroup_skb, _}, st.prog.hook) do
        []
      else
        [
          {:mov64, :r1, :r9},
          {:and64, :r1, @flag_eth_ok},
          {:jeq64, :r1, 0, hit_lbl}
        ]
      end

    insns =
      [src_marker(op)] ++
        eth_check ++
        [
          {:mov64, :r1, :r9},
          {:and64, :r1, @flag_ipv4_invalid},
          {:jeq64, :r1, 0, cont_lbl},
          {:label, hit_lbl}
        ] ++
        hit_side_effects ++
        emit_return(st.prog.hook, :drop) ++
        [{:label, cont_lbl}] ++
        cont_dbg

    {insns, st}
  end

  defp lower_op(%Op{op: :scope, args: args} = op, st) do
    proto = Map.get(args, :proto, :any)
    match_dir = Map.get(args, :match, :dport)
    ports = Map.get(args, :ports)
    inner_ops = Map.get(args, :ops, [])

    {skip_lbl, st} = fresh_label(st, :scope_skip)

    l4_guard = [
      src_marker(op),
      {:mov64, :r1, :r9},
      {:and64, :r1, @flag_l4_ok},
      {:jeq64, :r1, 0, skip_lbl}
    ]

    proto_guard =
      case proto do
        :any ->
          []

        :tcp ->
          [
            {:mov64, :r1, :r9},
            {:rsh64, :r1, 8},
            {:and64, :r1, 0xFF},
            {:jne64, :r1, 6, skip_lbl}
          ]

        :udp ->
          [
            {:mov64, :r1, :r9},
            {:rsh64, :r1, 8},
            {:and64, :r1, 0xFF},
            {:jne64, :r1, 17, skip_lbl}
          ]
      end

    {port_guard, st} = emit_scope_port_guard(ports, match_dir, skip_lbl, st)

    {inner_chunks, st} =
      Enum.reduce(inner_ops, {[], st}, fn %Op{} = inner_op, {chunks, st_acc} ->
        {insns, st_next} = lower_op(inner_op, st_acc)
        {[insns | chunks], st_next}
      end)

    inner_flat = inner_chunks |> Enum.reverse() |> List.flatten()
    insns = l4_guard ++ proto_guard ++ port_guard ++ inner_flat ++ [{:label, skip_lbl}]
    {insns, st}
  end

  defp lower_op(%Op{op: :match_l4_port, args: args} = op, st) do
    proto_num = if args.proto == :udp, do: 17, else: 6

    port_slot =
      if Map.get(args, :direction, :dport) == :sport, do: @slot_l4_sport, else: @slot_l4_dport

    ports = args.ports
    action = Map.get(args, :action, :drop)

    {cont_lbl, st} = fresh_label(st, :l4_cont)
    {hit_side_effects, st} = emit_match_side_effects(op, args, action, st)
    {cont_dbg, st} = maybe_emit_debug_trace(op, :cont, st)

    {port_check_insns, st} =
      case ports do
        [single_port] ->
          {[{:jne64, :r1, htons(single_port), cont_lbl}], st}

        many_ports ->
          {hit_lbl, st} = fresh_label(st, :l4_hit)

          checks =
            Enum.map(many_ports, fn p -> {:jeq64, :r1, htons(p), hit_lbl} end) ++
              [{:ja, cont_lbl}, {:label, hit_lbl}]

          {checks, st}
      end

    insns =
      [
        src_marker(op),
        {:mov64, :r1, :r9},
        {:and64, :r1, @flag_l4_ok},
        {:jeq64, :r1, 0, cont_lbl},
        {:mov64, :r1, :r9},
        {:rsh64, :r1, 8},
        {:and64, :r1, 0xFF},
        {:jne64, :r1, proto_num, cont_lbl},
        {:ldx_mem, :h, :r1, :r10, port_slot}
      ] ++
        port_check_insns ++
        hit_side_effects ++
        emit_return(st.prog.hook, action) ++
        [{:label, cont_lbl}] ++
        cont_dbg

    {insns, st}
  end

  defp lower_op(%Op{op: :blocklist_lookup, args: args} = op, st) do
    map_def = fetch_map!(st, args.map)
    ip_slot = if Map.get(args, :field, :src) == :dst, do: @slot_ipv4_dst, else: @slot_ipv4_src
    action = Map.get(args, :action, :drop)

    {cont_lbl, st} = fresh_label(st, :bl_cont)
    {hit_side_effects, st} = emit_match_side_effects(op, args, action, st)
    {cont_dbg, st} = maybe_emit_debug_trace(op, :cont, st)

    key_setup =
      if map_def.kind == :lpm_trie do
        [
          {:st_mem, :w, :r10, -8, 32},
          {:ldx_mem, :w, :r1, :r10, ip_slot},
          {:stx_mem, :w, :r10, :r1, -4},
          {:mov64, :r2, :r10},
          {:add64, :r2, -8}
        ]
      else
        [
          {:ldx_mem, :w, :r1, :r10, ip_slot},
          {:stx_mem, :w, :r10, :r1, -4},
          {:mov64, :r2, :r10},
          {:add64, :r2, -4}
        ]
      end

    insns =
      [
        src_marker(op),
        {:mov64, :r1, :r9},
        {:and64, :r1, @flag_ipv4_ok},
        {:jeq64, :r1, 0, cont_lbl}
      ] ++
        key_setup ++
        [
          {:ld_map_fd, :r1, map_def.name},
          {:call, :map_lookup_elem},
          {:jeq64, :r0, 0, cont_lbl}
        ] ++
        hit_side_effects ++
        emit_return(st.prog.hook, action) ++
        [{:label, cont_lbl}] ++
        cont_dbg

    {insns, st}
  end

  defp lower_op(%Op{op: :tls_sni, args: args} = op, st) do
    domains_map = fetch_map!(st, args.map).name
    scratch_map = IR.sni_scratch_map_name()
    flows_map = IR.sni_flows_map_name()
    mode = Map.get(args, :mode, :blocklist)
    ech_action = Map.get(args, :ech_action, :pass)
    split_action = Map.get(args, :split_action, :pass)
    max_ext = Map.get(args, :max_extensions, 16)
    l3_off = if match?({:cgroup_skb, _}, st.prog.hook), do: 0, else: 14
    {data_off, data_end_off} = ctx_offsets(st.prog.hook)

    {skip_lbl, st} = fresh_label(st, :sni_skip)
    {restore_cont_lbl, st} = fresh_label(st, :sni_restore_cont)
    {not_syn_lbl, st} = fresh_label(st, :sni_not_syn)
    {cache_miss_lbl, st} = fresh_label(st, :sni_cache_miss)
    {len_clamped_lbl, st} = fresh_label(st, :sni_len_clamped)
    {ext_hdr_missing_lbl, st} = fresh_label(st, :sni_ext_hdr_missing)
    {ext_trunc_lbl, st} = fresh_label(st, :sni_ext_trunc)
    {ext_scan_lbl, st} = fresh_label(st, :sni_ext_scan)
    {ext_end_lbl, st} = fresh_label(st, :sni_ext_end)
    {found_sni_lbl, st} = fresh_label(st, :sni_found)
    {no_trailing_dot_lbl, st} = fresh_label(st, :sni_no_dot)
    {rev_loop_lbl, st} = fresh_label(st, :sni_rev_loop)
    {ech_lbl, st} = fresh_label(st, :sni_ech)
    {split_lbl, st} = fresh_label(st, :sni_split)
    {no_sni_lbl, st} = fresh_label(st, :sni_none)
    {allow_cache_lbl, st} = fresh_label(st, :sni_allow_cache)
    {block_cache_lbl, st} = fresh_label(st, :sni_block_cache)
    {block_cached_lbl, st} = fresh_label(st, :sni_block_cached)

    {hit_side_effects, st} = emit_match_side_effects(op, args, :drop, st)
    {cont_dbg, st} = maybe_emit_debug_trace(op, :cont, st)

    {split_alert_insns, st} =
      if split_action == :alert and Map.get(args, :emit) != nil do
        stream_def = fetch_map!(st, args.emit)
        emit_ringbuf_record(stream_def.name, op.plug_id, :pass, st)
      else
        {[], st}
      end

    l3_add = if l3_off > 0, do: [{:add64, :r7, l3_off}], else: []

    {ext_iters, st} =
      Enum.reduce(1..max_ext, {[], st}, fn _, {acc, st_acc} ->
        if ech_action == :drop do
          {next_ext_lbl, st_acc} = fresh_label(st_acc, :sni_next_ext)

          chunk = [
            {:jgt64, :r7, @sni_max_copy - 4, ext_end_lbl},
            {:mov64, :r1, :r7},
            {:add64, :r1, 4},
            {:jgt64, :r1, :r8, ext_end_lbl},
            {:mov64, :r2, :r9},
            {:add64, :r2, @sni_buf_off},
            {:add64, :r2, :r7},
            {:ldx_mem, :b, :r3, :r2, 0},
            {:lsh64, :r3, 8},
            {:ldx_mem, :b, :r4, :r2, 1},
            {:or64, :r3, :r4},
            {:ldx_mem, :b, :r4, :r2, 2},
            {:lsh64, :r4, 8},
            {:ldx_mem, :b, :r5, :r2, 3},
            {:or64, :r4, :r5},
            {:add64, :r7, 4},
            {:jeq64, :r3, 0xFE0D, ech_lbl},
            {:jne64, :r3, 0x0000, next_ext_lbl},
            {:stx_mem, :w, :r9, :r7, @sni_tmp_off},
            {:label, next_ext_lbl},
            {:add64, :r7, :r4},
            {:jge64, :r7, :r8, ext_end_lbl}
          ]

          {[chunk | acc], st_acc}
        else
          chunk = [
            {:jgt64, :r7, @sni_max_copy - 4, ext_end_lbl},
            {:mov64, :r1, :r7},
            {:add64, :r1, 4},
            {:jgt64, :r1, :r8, ext_end_lbl},
            {:mov64, :r2, :r9},
            {:add64, :r2, @sni_buf_off},
            {:add64, :r2, :r7},
            {:ldx_mem, :b, :r3, :r2, 0},
            {:lsh64, :r3, 8},
            {:ldx_mem, :b, :r4, :r2, 1},
            {:or64, :r3, :r4},
            {:ldx_mem, :b, :r4, :r2, 2},
            {:lsh64, :r4, 8},
            {:ldx_mem, :b, :r5, :r2, 3},
            {:or64, :r4, :r5},
            {:add64, :r7, 4},
            {:jeq64, :r3, 0xFE0D, ech_lbl},
            {:jeq64, :r3, 0x0000, found_sni_lbl},
            {:add64, :r7, :r4},
            {:jge64, :r7, :r8, ext_end_lbl}
          ]

          {[chunk | acc], st_acc}
        end
      end)

    ext_iters_flat = ext_iters |> Enum.reverse() |> List.flatten()

    saved_sni_init =
      if ech_action == :drop do
        [{:st_mem, :w, :r9, @sni_tmp_off, 0}]
      else
        []
      end

    ext_end_check =
      if ech_action == :drop do
        [
          {:ldx_mem, :w, :r7, :r9, @sni_tmp_off},
          {:jne64, :r7, 0, found_sni_lbl}
        ]
      else
        []
      end

    lpm_branch =
      case mode do
        :blocklist ->
          [
            {:jne64, :r0, 0, block_cache_lbl},
            {:ja, allow_cache_lbl}
          ]

        :allowlist ->
          [
            {:jne64, :r0, 0, allow_cache_lbl},
            {:ja, block_cache_lbl}
          ]
      end

    ech_branch =
      case ech_action do
        :drop -> [{:ja, block_cache_lbl}]
        :pass -> [{:ja, allow_cache_lbl}]
      end

    no_sni_branch =
      case mode do
        :allowlist -> [{:ja, block_cache_lbl}]
        :blocklist -> [{:ja, allow_cache_lbl}]
      end

    split_branch =
      case split_action do
        :drop ->
          [{:ja, block_cache_lbl}]

        :pass ->
          [{:ja, restore_cont_lbl}]

        :alert ->
          [
            {:ldx_mem, :w, :r9, :r10, @slot_saved_flags},
            {:ldx_mem, :w, :r7, :r6, data_off},
            {:ldx_mem, :w, :r8, :r6, data_end_off}
          ] ++ split_alert_insns ++ [{:ja, skip_lbl}]
      end

    insns =
      [
        src_marker(op),
        # Fast-path guard: IPv4 + TCP only
        {:mov64, :r1, :r9},
        {:and64, :r1, @flag_l4_ok},
        {:jeq64, :r1, 0, skip_lbl},
        {:mov64, :r1, :r9},
        {:rsh64, :r1, 8},
        {:and64, :r1, 0xFF},
        {:jne64, :r1, 6, skip_lbl},
        # Lookup per-CPU scratch buffer and save parser flags in stack slot
        {:st_mem, :w, :r10, -4, 0},
        {:mov64, :r2, :r10},
        {:add64, :r2, -4},
        {:ld_map_fd, :r1, scratch_map},
        {:call, :map_lookup_elem},
        {:jeq64, :r0, 0, skip_lbl},
        {:stx_mem, :w, :r10, :r9, @slot_saved_flags},
        {:mov64, :r9, :r0},
        # Build 12B 5-tuple flow key in scratch[260..271]
        {:ldx_mem, :w, :r1, :r10, @slot_ipv4_src},
        {:stx_mem, :w, :r9, :r1, @sni_flow_key_off},
        {:ldx_mem, :w, :r1, :r10, @slot_ipv4_dst},
        {:stx_mem, :w, :r9, :r1, @sni_flow_key_off + 4},
        {:ldx_mem, :h, :r1, :r10, @slot_l4_sport},
        {:stx_mem, :h, :r9, :r1, @sni_flow_key_off + 8},
        {:ldx_mem, :h, :r1, :r10, @slot_l4_dport},
        {:stx_mem, :h, :r9, :r1, @sni_flow_key_off + 10},
        # Load IPv4 ver_ihl to locate TCP header safely across paged skbs
        {:mov64, :r1, :r6},
        {:mov64, :r2, l3_off},
        {:mov64, :r3, :r9},
        {:add64, :r3, @sni_tmp_off},
        {:mov64, :r4, 1},
        {:call, :skb_load_bytes},
        {:jne64, :r0, 0, restore_cont_lbl},
        {:ldx_mem, :b, :r7, :r9, @sni_tmp_off},
        {:and64, :r7, 0x0F},
        {:jlt64, :r7, 5, restore_cont_lbl},
        {:lsh64, :r7, 2}
      ] ++
        l3_add ++
        [
          # Load TCP doff (byte 12) + flags (byte 13)
          {:mov64, :r1, :r6},
          {:mov64, :r2, :r7},
          {:add64, :r2, 12},
          {:mov64, :r3, :r9},
          {:add64, :r3, @sni_tmp_off},
          {:mov64, :r4, 2},
          {:call, :skb_load_bytes},
          {:jne64, :r0, 0, restore_cont_lbl},
          {:ldx_mem, :b, :r1, :r9, @sni_tmp_off + 1},
          {:and64, :r1, 0x02},
          {:jeq64, :r1, 0, not_syn_lbl},
          # TCP SYN resets any stale cached verdict for this 5-tuple
          {:ld_map_fd, :r1, flows_map},
          {:mov64, :r2, :r9},
          {:add64, :r2, @sni_flow_key_off},
          {:call, :map_delete_elem},
          {:ja, restore_cont_lbl},
          {:label, not_syn_lbl},
          # Check 5-tuple LRU_HASH flow cache (1 = allow, 2 = block)
          {:ld_map_fd, :r1, flows_map},
          {:mov64, :r2, :r9},
          {:add64, :r2, @sni_flow_key_off},
          {:call, :map_lookup_elem},
          {:jeq64, :r0, 0, cache_miss_lbl},
          {:ldx_mem, :w, :r1, :r0, 0},
          {:jeq64, :r1, 2, block_cached_lbl},
          {:ja, restore_cont_lbl},
          {:label, cache_miss_lbl},
          # Compute payload offset and clamp copy_len to [6, 1536]
          {:ldx_mem, :b, :r1, :r9, @sni_tmp_off},
          {:rsh64, :r1, 4},
          {:jlt64, :r1, 5, restore_cont_lbl},
          {:lsh64, :r1, 2},
          {:add64, :r7, :r1},
          {:ldx_mem, :w, :r8, :r6, @skb_len_off},
          {:jle64, :r8, :r7, restore_cont_lbl},
          {:sub64, :r8, :r7},
          {:jlt64, :r8, 6, restore_cont_lbl},
          {:jle64, :r8, @sni_max_copy, len_clamped_lbl},
          {:mov64, :r8, @sni_max_copy},
          {:label, len_clamped_lbl},
          {:mov64, :r1, :r6},
          {:mov64, :r2, :r7},
          {:mov64, :r3, :r9},
          {:add64, :r3, @sni_buf_off},
          {:mov64, :r4, :r8},
          {:call, :skb_load_bytes},
          {:jne64, :r0, 0, restore_cont_lbl},
          # Match TLS Handshake (0x16), version 0x0300..0x0304, ClientHello (0x01)
          {:ldx_mem, :b, :r1, :r9, @sni_buf_off + 0},
          {:jne64, :r1, 0x16, restore_cont_lbl},
          {:ldx_mem, :b, :r1, :r9, @sni_buf_off + 1},
          {:jne64, :r1, 0x03, restore_cont_lbl},
          {:ldx_mem, :b, :r1, :r9, @sni_buf_off + 2},
          {:jgt64, :r1, 0x04, restore_cont_lbl},
          {:ldx_mem, :b, :r1, :r9, @sni_buf_off + 5},
          {:jne64, :r1, 0x01, restore_cont_lbl},
          {:jlt64, :r8, 44, split_lbl},
          # SessionID: pos = 44 + session_id_len
          {:ldx_mem, :b, :r7, :r9, @sni_buf_off + 43},
          {:add64, :r7, 44},
          # CipherSuites: 2B BE length + bytes
          {:jgt64, :r7, @sni_max_copy - 2, split_lbl},
          {:mov64, :r1, :r7},
          {:add64, :r1, 2},
          {:jgt64, :r1, :r8, split_lbl},
          {:mov64, :r2, :r9},
          {:add64, :r2, @sni_buf_off},
          {:add64, :r2, :r7},
          {:ldx_mem, :b, :r3, :r2, 0},
          {:lsh64, :r3, 8},
          {:ldx_mem, :b, :r4, :r2, 1},
          {:or64, :r3, :r4},
          {:add64, :r7, 2},
          {:add64, :r7, :r3},
          {:jgt64, :r7, @sni_max_copy - 1, split_lbl},
          # CompressionMethods: 1B length + bytes
          {:mov64, :r1, :r7},
          {:add64, :r1, 1},
          {:jgt64, :r1, :r8, split_lbl},
          {:mov64, :r2, :r9},
          {:add64, :r2, @sni_buf_off},
          {:add64, :r2, :r7},
          {:ldx_mem, :b, :r3, :r2, 0},
          {:add64, :r7, 1},
          {:add64, :r7, :r3},
          # Extensions total length (2B BE)
          {:jgt64, :r7, @sni_max_copy - 2, ext_hdr_missing_lbl},
          {:mov64, :r1, :r7},
          {:add64, :r1, 2},
          {:jgt64, :r1, :r8, ext_hdr_missing_lbl},
          {:mov64, :r2, :r9},
          {:add64, :r2, @sni_buf_off},
          {:add64, :r2, :r7},
          {:ldx_mem, :b, :r3, :r2, 0},
          {:lsh64, :r3, 8},
          {:ldx_mem, :b, :r4, :r2, 1},
          {:or64, :r3, :r4},
          {:add64, :r7, 2},
          {:mov64, :r1, :r7},
          {:add64, :r1, :r3},
          {:jgt64, :r1, :r8, ext_trunc_lbl},
          {:st_mem, :w, :r9, @sni_trunc_off, 0},
          {:mov64, :r8, :r1},
          {:ja, ext_scan_lbl},
          {:label, ext_trunc_lbl},
          {:st_mem, :w, :r9, @sni_trunc_off, 1},
          {:ja, ext_scan_lbl},
          {:label, ext_hdr_missing_lbl},
          {:ldx_mem, :b, :r1, :r9, @sni_buf_off + 3},
          {:lsh64, :r1, 8},
          {:ldx_mem, :b, :r2, :r9, @sni_buf_off + 4},
          {:or64, :r1, :r2},
          {:add64, :r1, 5},
          {:jlt64, :r8, :r1, split_lbl},
          {:ja, no_sni_lbl},
          {:label, ext_scan_lbl}
        ] ++
        saved_sni_init ++
        ext_iters_flat ++
        [
          {:label, ext_end_lbl}
        ] ++
        ext_end_check ++
        [
          {:ldx_mem, :w, :r1, :r9, @sni_trunc_off},
          {:jne64, :r1, 0, split_lbl},
          {:ja, no_sni_lbl},
          # Shared SNI extraction + branchless lowercase reverse + LPM_TRIE lookup
          {:label, found_sni_lbl},
          {:jgt64, :r7, @sni_max_copy - 5, split_lbl},
          {:mov64, :r1, :r7},
          {:add64, :r1, 5},
          {:jgt64, :r1, :r8, split_lbl},
          {:mov64, :r2, :r9},
          {:add64, :r2, @sni_buf_off},
          {:add64, :r2, :r7},
          {:ldx_mem, :b, :r3, :r2, 2},
          {:jne64, :r3, 0, no_sni_lbl},
          {:ldx_mem, :b, :r4, :r2, 3},
          {:lsh64, :r4, 8},
          {:ldx_mem, :b, :r5, :r2, 4},
          {:or64, :r4, :r5},
          {:jeq64, :r4, 0, no_sni_lbl},
          {:jgt64, :r4, 253, no_sni_lbl},
          {:add64, :r7, 5},
          {:mov64, :r1, :r7},
          {:add64, :r1, :r4},
          {:jgt64, :r1, :r8, split_lbl},
          {:jgt64, :r7, @sni_max_copy - 1, split_lbl},
          # Strip optional trailing '.' (RFC 6066 / FQDN)
          {:mov64, :r1, :r7},
          {:add64, :r1, :r4},
          {:sub64, :r1, 1},
          {:jgt64, :r1, @sni_max_copy - 1, split_lbl},
          {:mov64, :r2, :r9},
          {:add64, :r2, @sni_buf_off},
          {:add64, :r2, :r1},
          {:ldx_mem, :b, :r3, :r2, 0},
          {:jne64, :r3, ?., no_trailing_dot_lbl},
          {:sub64, :r4, 1},
          {:jeq64, :r4, 0, no_sni_lbl},
          {:label, no_trailing_dot_lbl},
          {:mov64, :r8, :r4},
          {:jgt64, :r8, 253, no_sni_lbl},
          # Single bounded loop: reverse + branchless ASCII lowercase into scratch[4..4+sni_len-1]
          {:mov64, :r5, 0},
          {:label, rev_loop_lbl},
          {:mov64, :r3, :r8},
          {:sub64, :r3, 1},
          {:sub64, :r3, :r5},
          {:and64, :r3, 0xFF},
          {:mov64, :r4, :r7},
          {:add64, :r4, :r3},
          {:mov64, :r2, :r9},
          {:add64, :r2, @sni_buf_off},
          {:add64, :r2, :r4},
          {:ldx_mem, :b, :r0, :r2, 0},
          {:mov64, :r1, :r0},
          {:sub64, :r1, 65},
          {:mov64, :r2, 90},
          {:sub64, :r2, :r0},
          {:or64, :r1, :r2},
          {:xor64, :r1, -1},
          {:rsh64, :r1, 63},
          {:lsh64, :r1, 5},
          {:or64, :r0, :r1},
          {:mov64, :r3, :r5},
          {:and64, :r3, 0xFF},
          {:mov64, :r2, :r9},
          {:add64, :r2, @sni_lpm_data_off},
          {:add64, :r2, :r3},
          {:stx_mem, :b, :r2, :r0, 0},
          {:add64, :r5, 1},
          {:jlt64, :r5, :r8, rev_loop_lbl},
          # Append NUL terminator at data[sni_len] and set prefixlen = (sni_len + 1) * 8
          {:mov64, :r3, :r8},
          {:and64, :r3, 0xFF},
          {:mov64, :r2, :r9},
          {:add64, :r2, @sni_lpm_data_off},
          {:add64, :r2, :r3},
          {:st_mem, :b, :r2, 0, 0},
          {:mov64, :r1, :r8},
          {:add64, :r1, 1},
          {:lsh64, :r1, 3},
          {:stx_mem, :w, :r9, :r1, @sni_lpm_prefix_off},
          # Single LPM_TRIE lookup handles exact + arbitrary-depth *.suffix wildcards
          {:ld_map_fd, :r1, domains_map},
          {:mov64, :r2, :r9},
          {:call, :map_lookup_elem}
        ] ++
        lpm_branch ++
        [
          {:label, ech_lbl}
        ] ++
        ech_branch ++
        [
          {:label, no_sni_lbl}
        ] ++
        no_sni_branch ++
        [
          {:label, split_lbl}
        ] ++
        split_branch ++
        [
          {:label, allow_cache_lbl},
          {:st_mem, :w, :r9, @sni_flow_val_off, 1},
          {:ld_map_fd, :r1, flows_map},
          {:mov64, :r2, :r9},
          {:add64, :r2, @sni_flow_key_off},
          {:mov64, :r3, :r9},
          {:add64, :r3, @sni_flow_val_off},
          {:mov64, :r4, 0},
          {:call, :map_update_elem},
          {:ja, restore_cont_lbl},
          {:label, block_cache_lbl},
          {:st_mem, :w, :r9, @sni_flow_val_off, 2},
          {:ld_map_fd, :r1, flows_map},
          {:mov64, :r2, :r9},
          {:add64, :r2, @sni_flow_key_off},
          {:mov64, :r3, :r9},
          {:add64, :r3, @sni_flow_val_off},
          {:mov64, :r4, 0},
          {:call, :map_update_elem},
          {:label, block_cached_lbl},
          {:ldx_mem, :w, :r9, :r10, @slot_saved_flags},
          {:ldx_mem, :w, :r7, :r6, data_off},
          {:ldx_mem, :w, :r8, :r6, data_end_off}
        ] ++
        hit_side_effects ++
        emit_return(st.prog.hook, :drop) ++
        [
          {:label, restore_cont_lbl},
          {:ldx_mem, :w, :r9, :r10, @slot_saved_flags},
          {:ldx_mem, :w, :r7, :r6, data_off},
          {:ldx_mem, :w, :r8, :r6, data_end_off},
          {:label, skip_lbl}
        ] ++
        cont_dbg

    {insns, st}
  end

  defp lower_op(%Op{op: :count_packets, args: args} = op, st) do
    map_def = fetch_map!(st, args.map)
    slot = Map.get(args, :slot, 0)
    bytes = Map.get(args, :bytes, false)
    byte_slot = Map.get(args, :byte_slot, 1)

    {pkt_inc, st} = emit_counter_inc(map_def, slot, 1, st)

    {byte_inc, st} =
      if bytes do
        emit_byte_counter_inc(map_def, byte_slot, st)
      else
        {[], st}
      end

    {cont_dbg, st} = maybe_emit_debug_trace(op, :cont, st)

    {[src_marker(op)] ++ pkt_inc ++ byte_inc ++ cont_dbg, st}
  end

  defp lower_op(%Op{op: :count_tracepoint, args: args} = op, st) do
    map_def = fetch_map!(st, args.map)
    slot = Map.get(args, :slot, 0)
    {inc, st} = emit_counter_inc(map_def, slot, 1, st)
    {cont_dbg, st} = maybe_emit_debug_trace(op, :cont, st)

    {[src_marker(op)] ++ inc ++ cont_dbg, st}
  end

  defp lower_op(%Op{op: :emit_ringbuf, args: args} = op, st) do
    stream_def = fetch_map!(st, args.stream)
    action = Map.get(args, :action, :cont)
    every = Map.get(args, :every, 1)

    {emit_insns, st} =
      if every > 1 do
        {sample_slot, st} = alloc_sampler_slot(st)
        {skip_lbl, st} = fresh_label(st, :sample_skip)
        {check_insns, st} = emit_sample_check(sample_slot, every, skip_lbl, st)
        {rb_insns, st} = emit_ringbuf_record(stream_def.name, op.plug_id, action, st)
        {check_insns ++ rb_insns ++ [{:label, skip_lbl}], st}
      else
        emit_ringbuf_record(stream_def.name, op.plug_id, action, st)
      end

    {cont_dbg, st} = maybe_emit_debug_trace(op, :cont, st)

    {[src_marker(op)] ++ emit_insns ++ cont_dbg, st}
  end

  defp lower_op(%Op{op: :return, args: args} = op, st) do
    action = Map.fetch!(args, :action)
    {dbg, st} = maybe_emit_debug_trace(op, action, st)
    {[src_marker(op)] ++ dbg ++ emit_return(st.prog.hook, action), st}
  end

  defp emit_scope_port_guard(nil, _match_dir, _skip_lbl, st), do: {[], st}

  defp emit_scope_port_guard(ports, match_dir, skip_lbl, st)
       when match_dir in [:dport, :sport] do
    slot = if match_dir == :sport, do: @slot_l4_sport, else: @slot_l4_dport

    case ports do
      [single_port] ->
        {[
           {:ldx_mem, :h, :r1, :r10, slot},
           {:jne64, :r1, htons(single_port), skip_lbl}
         ], st}

      many_ports ->
        {enter_lbl, st} = fresh_label(st, :scope_enter)

        checks =
          [{:ldx_mem, :h, :r1, :r10, slot}] ++
            Enum.map(many_ports, fn p -> {:jeq64, :r1, htons(p), enter_lbl} end) ++
            [{:ja, skip_lbl}, {:label, enter_lbl}]

        {checks, st}
    end
  end

  defp emit_scope_port_guard(ports, :either, skip_lbl, st) do
    {enter_lbl, st} = fresh_label(st, :scope_enter)

    checks =
      [{:ldx_mem, :h, :r1, :r10, @slot_l4_dport}] ++
        Enum.map(ports, fn p -> {:jeq64, :r1, htons(p), enter_lbl} end) ++
        [{:ldx_mem, :h, :r1, :r10, @slot_l4_sport}] ++
        Enum.map(ports, fn p -> {:jeq64, :r1, htons(p), enter_lbl} end) ++
        [{:ja, skip_lbl}, {:label, enter_lbl}]

    {checks, st}
  end

  defp lower_epilogue(%{prog: %Program{ops: ops} = prog} = st) do
    ends_with_return? =
      case List.last(ops) do
        %Op{op: :return} -> true
        _ -> false
      end

    if ends_with_return? do
      {[], st}
    else
      action = prog.default_action

      src =
        {:src,
         %{
           plug: nil,
           plug_id: 0,
           op: :default_return,
           file: nil,
           line: nil,
           desc: "default #{action}"
         }}

      {dbg, st} = maybe_emit_debug_trace(%Op{op: :return, plug_id: 0}, action, st)
      {[src] ++ dbg ++ emit_return(prog.hook, action), st}
    end
  end

  defp emit_match_side_effects(op, args, action, st) do
    {cnt_insns, st} =
      case Map.get(args, :count) do
        nil -> {[], st}
        map_ref -> emit_counter_inc(fetch_map!(st, map_ref), 0, 1, st)
      end

    {rb_insns, st} =
      case Map.get(args, :emit) do
        nil ->
          {[], st}

        stream_ref ->
          stream_def = fetch_map!(st, stream_ref)
          emit_ringbuf_record(stream_def.name, op.plug_id, action, st)
      end

    {dbg_insns, st} = maybe_emit_debug_trace(op, action, st)
    {cnt_insns ++ rb_insns ++ dbg_insns, st}
  end

  defp maybe_emit_debug_trace(_op, _action, %{ctx: %{debug_trace: false}} = st), do: {[], st}

  defp maybe_emit_debug_trace(%Op{plug_id: plug_id}, action, %{ctx: %{debug_sample: sample}} = st) do
    rb_name = IR.debug_ringbuf_name()

    if sample > 1 do
      {skip_lbl, st} = fresh_label(st, :dbg_skip)
      {rb_insns, st} = emit_ringbuf_record(rb_name, plug_id, action, st)

      insns =
        [
          {:mov64, :r1, :r9},
          {:and64, :r1, @flag_debug_active},
          {:jeq64, :r1, 0, skip_lbl}
        ] ++ rb_insns ++ [{:label, skip_lbl}]

      {insns, st}
    else
      emit_ringbuf_record(rb_name, plug_id, action, st)
    end
  end

  defp emit_counter_inc(%MapDef{name: map_name, kind: kind}, slot, delta, st) do
    {done_lbl, st} = fresh_label(st, :cnt_done)

    inc_body =
      if kind == :percpu_array do
        [
          {:ldx_mem, :dw, :r1, :r0, 0},
          {:add64, :r1, delta},
          {:stx_mem, :dw, :r0, :r1, 0}
        ]
      else
        [
          {:mov64, :r1, delta},
          {:atomic_add64, :r0, 0, :r1}
        ]
      end

    insns =
      [
        {:st_mem, :w, :r10, -4, slot},
        {:mov64, :r2, :r10},
        {:add64, :r2, -4},
        {:ld_map_fd, :r1, map_name},
        {:call, :map_lookup_elem},
        {:jeq64, :r0, 0, done_lbl}
      ] ++ inc_body ++ [{:label, done_lbl}]

    {insns, st}
  end

  defp emit_byte_counter_inc(%MapDef{name: map_name, kind: kind}, byte_slot, st) do
    {done_lbl, st} = fresh_label(st, :byte_cnt_done)

    inc_body =
      if kind == :percpu_array do
        [
          {:mov64, :r1, :r8},
          {:sub64, :r1, :r7},
          {:ldx_mem, :dw, :r2, :r0, 0},
          {:add64, :r2, :r1},
          {:stx_mem, :dw, :r0, :r2, 0}
        ]
      else
        [
          {:mov64, :r1, :r8},
          {:sub64, :r1, :r7},
          {:atomic_add64, :r0, 0, :r1}
        ]
      end

    insns =
      [
        {:st_mem, :w, :r10, -4, byte_slot},
        {:mov64, :r2, :r10},
        {:add64, :r2, -4},
        {:ld_map_fd, :r1, map_name},
        {:call, :map_lookup_elem},
        {:jeq64, :r0, 0, done_lbl}
      ] ++ inc_body ++ [{:label, done_lbl}]

    {insns, st}
  end

  defp emit_ringbuf_record(stream_name, plug_id, action, st) do
    drop_map_name = IR.drop_counter_name(stream_name)
    action_code = Packet.encode_action_code(action)
    {drop_lbl, st} = fresh_label(st, :rb_drop)
    {done_lbl, st} = fresh_label(st, :rb_done)

    payload_writes =
      if st.hdrs.needs_header_cache do
        [
          {:st_mem, :h, :r0, 0, plug_id},
          {:st_mem, :h, :r0, 2, action_code},
          {:ldx_mem, :w, :r1, :r10, @slot_ipv4_src},
          {:stx_mem, :w, :r0, :r1, 4},
          {:ldx_mem, :w, :r1, :r10, @slot_ipv4_dst},
          {:stx_mem, :w, :r0, :r1, 8},
          {:ldx_mem, :h, :r1, :r10, @slot_l4_sport},
          {:stx_mem, :h, :r0, :r1, 12},
          {:ldx_mem, :h, :r1, :r10, @slot_l4_dport},
          {:stx_mem, :h, :r0, :r1, 14}
        ]
      else
        [
          {:st_mem, :h, :r0, 0, plug_id},
          {:st_mem, :h, :r0, 2, action_code},
          {:st_mem, :w, :r0, 4, 0},
          {:st_mem, :w, :r0, 8, 0},
          {:st_mem, :w, :r0, 12, 0}
        ]
      end

    insns =
      [
        {:ld_map_fd, :r1, stream_name},
        {:mov64, :r2, 16},
        {:mov64, :r3, 0},
        {:call, :ringbuf_reserve},
        {:jeq64, :r0, 0, drop_lbl}
      ] ++
        payload_writes ++
        [
          {:mov64, :r1, :r0},
          {:mov64, :r2, 0},
          {:call, :ringbuf_submit},
          {:ja, done_lbl},
          {:label, drop_lbl},
          {:st_mem, :w, :r10, -4, 0},
          {:mov64, :r2, :r10},
          {:add64, :r2, -4},
          {:ld_map_fd, :r1, drop_map_name},
          {:call, :map_lookup_elem},
          {:jeq64, :r0, 0, done_lbl},
          {:ldx_mem, :dw, :r1, :r0, 0},
          {:add64, :r1, 1},
          {:stx_mem, :dw, :r0, :r1, 0},
          {:label, done_lbl}
        ]

    {insns, st}
  end

  defp emit_sample_check(slot, every, skip_lbl, st) do
    mod_op =
      if band(every, every - 1) == 0 do
        {:and64, :r1, every - 1}
      else
        {:mod64, :r1, every}
      end

    insns = [
      {:st_mem, :w, :r10, -4, slot},
      {:mov64, :r2, :r10},
      {:add64, :r2, -4},
      {:ld_map_fd, :r1, IR.sample_counter_name()},
      {:call, :map_lookup_elem},
      {:jeq64, :r0, 0, skip_lbl},
      {:ldx_mem, :dw, :r1, :r0, 0},
      {:mov64, :r2, :r1},
      {:add64, :r2, 1},
      {:stx_mem, :dw, :r0, :r2, 0},
      mod_op,
      {:jne64, :r1, 0, skip_lbl}
    ]

    {insns, st}
  end

  defp emit_return({:tracepoint, _}, _action), do: [{:mov32, :r0, 0}, :exit]

  defp emit_return(hook, action) do
    code = hook_return_code(hook, action)

    if code < 0 do
      [{:mov64, :r0, code}, :exit]
    else
      [{:mov32, :r0, code}, :exit]
    end
  end

  defp hook_return_code(:xdp, :aborted), do: 0
  defp hook_return_code(:xdp, :drop), do: 1
  defp hook_return_code(:xdp, :pass), do: 2
  defp hook_return_code(:xdp, :tx), do: 3
  defp hook_return_code(:xdp, :redirect), do: 4
  defp hook_return_code({:tcx, _}, :next), do: -1
  defp hook_return_code({:tcx, _}, :pass), do: 0
  defp hook_return_code({:tcx, _}, :drop), do: 2
  defp hook_return_code({:tcx, _}, :redirect), do: 7
  defp hook_return_code({:cgroup_skb, _}, :drop), do: 0
  defp hook_return_code({:cgroup_skb, _}, :pass), do: 1

  defp ctx_offsets(:xdp), do: {@xdp_data_off, @xdp_data_end_off}
  defp ctx_offsets({:tcx, _}), do: {@skb_data_off, @skb_data_end_off}
  defp ctx_offsets({:cgroup_skb, _}), do: {@skb_data_off, @skb_data_end_off}

  defp htons(val) when is_integer(val) do
    (val &&& 0xFF) <<< 8 ||| (val >>> 8 &&& 0xFF)
  end

  defp fetch_map!(%{ctx: %{maps_by_id: bi, maps_by_name: bn}}, ref) when is_atom(ref) do
    Map.get(bi, ref) || Map.fetch!(bn, Atom.to_string(ref))
  end

  defp fetch_map!(%{ctx: %{maps_by_name: bn}}, ref) when is_binary(ref) do
    Map.fetch!(bn, ref)
  end

  defp fresh_label(%{next_lbl: n} = st, prefix) do
    {:"#{prefix}_#{n}", %{st | next_lbl: n + 1}}
  end

  defp alloc_sampler_slot(%{next_sampler_slot: slot} = st) do
    {slot, %{st | next_sampler_slot: slot + 1}}
  end

  defp src_marker(%Op{} = op) do
    {:src,
     %{
       plug: op.plug,
       plug_id: op.plug_id,
       op: op.op,
       file: op.file,
       line: op.line,
       desc: op.desc
     }}
  end

  # ==================== Built-in Low-Level Generators (Preserved) ====================

  @doc """
  Builds a ready-to-load XDP program in pure Elixir that counts packets in a
  BTF-defined `BPF_MAP_TYPE_ARRAY` or `BPF_MAP_TYPE_PERCPU_ARRAY` map
  (`key: u32`, `value: u64`) and returns `XDP_PASS` (2) by default.
  """
  def xdp_packet_counter(opts \\ []) do
    prog_name = Keyword.get(opts, :name, "pure_xdp_counter")
    map_name = Keyword.get(opts, :map_name, "pkt_cnt")
    action = Keyword.get(opts, :action, 2)
    max_entries = Keyword.get(opts, :max_entries, 1)
    key_index = Keyword.get(opts, :key_index, 0)

    percpu =
      Keyword.get(opts, :percpu, false) or
        Keyword.get(opts, :map_type) == :percpu_array

    map_type = if percpu, do: :percpu_array, else: :array

    inc_insns =
      if percpu do
        [
          {:ldx_mem, :dw, :r1, :r0, 0},
          {:add64, :r1, 1},
          {:stx_mem, :dw, :r0, :r1, 0}
        ]
      else
        [
          {:mov64, :r1, 1},
          {:atomic_add64, :r0, 0, :r1}
        ]
      end

    spec = %{
      section: "xdp",
      name: prog_name,
      license: "GPL",
      maps: [
        %{
          name: map_name,
          type: map_type,
          max_entries: max_entries,
          key_type: :u32,
          value_type: :u64
        }
      ],
      instructions:
        [
          {:mov32, :r1, key_index},
          {:stx_mem, :w, :r10, :r1, -4},
          {:mov64, :r2, :r10},
          {:add64, :r2, -4},
          {:ld_map_fd, :r1, map_name},
          {:call, :map_lookup_elem},
          {:jeq64, :r0, 0, :done}
        ] ++
          inc_insns ++
          [
            {:label, :done},
            {:mov32, :r0, action},
            :exit
          ]
    }

    compile_timed(spec)
  end

  @doc """
  Convenience wrapper for `xdp_packet_counter/1` using a lock-free
  `BPF_MAP_TYPE_PERCPU_ARRAY` counter map.
  """
  def xdp_percpu_packet_counter(opts \\ []) do
    opts
    |> Keyword.put(:percpu, true)
    |> xdp_packet_counter()
  end

  @doc """
  Builds a minimal pure-Elixir XDP program returning `action` (default `XDP_PASS = 2`).
  """
  def xdp_return(opts \\ []) do
    prog_name = Keyword.get(opts, :name, "pure_xdp_pass")
    action = Keyword.get(opts, :action, 2)

    compile_timed(%{
      section: "xdp",
      name: prog_name,
      license: "GPL",
      maps: [],
      instructions: [
        {:mov32, :r0, action},
        :exit
      ]
    })
  end

  # ==================== eBPF ISA v3 Assembler ====================

  defp assemble(instructions, maps) do
    map_names = MapSet.new(maps, & &1.name)

    # Pass 1: assign instruction indices (normal insn = 1 slot, ld_map_fd/ld_imm64 = 2 slots)
    {labels, _total_slots} =
      Enum.reduce(instructions, {%{}, 0}, fn
        {:label, name}, {lbls, slot} ->
          {Map.put(lbls, name, slot), slot}

        {:src, _meta}, acc ->
          acc

        {:ld_map_fd, _dst, _map_name}, {lbls, slot} ->
          {lbls, slot + 2}

        {:ld_imm64, _dst, _imm64}, {lbls, slot} ->
          {lbls, slot + 2}

        _insn, {lbls, slot} ->
          {lbls, slot + 1}
      end)

    # Pass 2: encode bytes, collect map relocations, and build insn -> source map
    result =
      Enum.reduce_while(instructions, {[], [], %{}, nil, 0}, fn
        {:label, _name}, acc ->
          {:cont, acc}

        {:src, meta}, {bins, rels, sm, _cur_src, slot} ->
          {:cont, {bins, rels, sm, meta, slot}}

        {:ld_map_fd, dst, map_name}, {bins, rels, sm, cur_src, slot} ->
          if MapSet.member?(map_names, map_name) do
            d = reg!(dst)
            bin = encode_ld_imm64(d, 0, 0)
            rel = %{offset: slot * 8, map_name: map_name}
            sm = maybe_put_src(sm, slot, cur_src)
            {:cont, {[bin | bins], [rel | rels], sm, cur_src, slot + 2}}
          else
            {:halt, {:error, {:unknown_map, map_name}}}
          end

        {:ld_imm64, dst, imm64}, {bins, rels, sm, cur_src, slot} when is_integer(imm64) ->
          bin = encode_ld_imm64(reg!(dst), 0, imm64)
          sm = maybe_put_src(sm, slot, cur_src)
          {:cont, {[bin | bins], rels, sm, cur_src, slot + 2}}

        insn, {bins, rels, sm, cur_src, slot} ->
          case encode_insn(insn, slot, labels) do
            {:ok, bin} ->
              sm = maybe_put_src(sm, slot, cur_src)
              {:cont, {[bin | bins], rels, sm, cur_src, slot + 1}}

            {:error, _} = err ->
              {:halt, err}
          end
      end)

    case result do
      {:error, _} = err ->
        err

      {bins, rels, sm, _cur_src, _slots} ->
        {:ok, bins |> Enum.reverse() |> IO.iodata_to_binary(), Enum.reverse(rels), sm}
    end
  end

  defp maybe_put_src(sm, _slot, nil), do: sm
  defp maybe_put_src(sm, slot, meta), do: Map.put(sm, slot, meta)

  defp encode_insn(:exit, _slot, _labels), do: {:ok, insn8(0x95, 0, 0, 0, 0)}

  defp encode_insn({:call, helper}, _slot, _labels) when is_atom(helper) do
    case Map.fetch(@helpers, helper) do
      {:ok, id} -> {:ok, insn8(0x85, 0, 0, 0, id)}
      :error -> {:error, {:unknown_helper, helper}}
    end
  end

  defp encode_insn({:call, id}, _slot, _labels) when is_integer(id),
    do: {:ok, insn8(0x85, 0, 0, 0, id)}

  # ALU64 / ALU32
  defp encode_insn({:mov64, dst, src}, _s, _l) when is_atom(src),
    do: {:ok, insn8(0xBF, reg!(dst), reg!(src), 0, 0)}

  defp encode_insn({:mov64, dst, imm}, _s, _l) when is_integer(imm),
    do: {:ok, insn8(0xB7, reg!(dst), 0, 0, imm)}

  defp encode_insn({:mov32, dst, src}, _s, _l) when is_atom(src),
    do: {:ok, insn8(0xBC, reg!(dst), reg!(src), 0, 0)}

  defp encode_insn({:mov32, dst, imm}, _s, _l) when is_integer(imm),
    do: {:ok, insn8(0xB4, reg!(dst), 0, 0, imm)}

  defp encode_insn({:add64, dst, src}, _s, _l) when is_atom(src),
    do: {:ok, insn8(0x0F, reg!(dst), reg!(src), 0, 0)}

  defp encode_insn({:add64, dst, imm}, _s, _l) when is_integer(imm),
    do: {:ok, insn8(0x07, reg!(dst), 0, 0, imm)}

  defp encode_insn({:sub64, dst, src}, _s, _l) when is_atom(src),
    do: {:ok, insn8(0x1F, reg!(dst), reg!(src), 0, 0)}

  defp encode_insn({:sub64, dst, imm}, _s, _l) when is_integer(imm),
    do: {:ok, insn8(0x17, reg!(dst), 0, 0, imm)}

  defp encode_insn({:add32, dst, src}, _s, _l) when is_atom(src),
    do: {:ok, insn8(0x0C, reg!(dst), reg!(src), 0, 0)}

  defp encode_insn({:add32, dst, imm}, _s, _l) when is_integer(imm),
    do: {:ok, insn8(0x04, reg!(dst), 0, 0, imm)}

  defp encode_insn({:sub32, dst, src}, _s, _l) when is_atom(src),
    do: {:ok, insn8(0x1C, reg!(dst), reg!(src), 0, 0)}

  defp encode_insn({:sub32, dst, imm}, _s, _l) when is_integer(imm),
    do: {:ok, insn8(0x14, reg!(dst), 0, 0, imm)}

  defp encode_insn({:and64, dst, src}, _s, _l) when is_atom(src),
    do: {:ok, insn8(0x5F, reg!(dst), reg!(src), 0, 0)}

  defp encode_insn({:and64, dst, imm}, _s, _l) when is_integer(imm),
    do: {:ok, insn8(0x57, reg!(dst), 0, 0, imm)}

  defp encode_insn({:or64, dst, src}, _s, _l) when is_atom(src),
    do: {:ok, insn8(0x4F, reg!(dst), reg!(src), 0, 0)}

  defp encode_insn({:or64, dst, imm}, _s, _l) when is_integer(imm),
    do: {:ok, insn8(0x47, reg!(dst), 0, 0, imm)}

  defp encode_insn({:xor64, dst, src}, _s, _l) when is_atom(src),
    do: {:ok, insn8(0xAF, reg!(dst), reg!(src), 0, 0)}

  defp encode_insn({:xor64, dst, imm}, _s, _l) when is_integer(imm),
    do: {:ok, insn8(0xA7, reg!(dst), 0, 0, imm)}

  defp encode_insn({:lsh64, dst, imm}, _s, _l) when is_integer(imm),
    do: {:ok, insn8(0x67, reg!(dst), 0, 0, imm)}

  defp encode_insn({:rsh64, dst, imm}, _s, _l) when is_integer(imm),
    do: {:ok, insn8(0x77, reg!(dst), 0, 0, imm)}

  defp encode_insn({:mod64, dst, imm}, _s, _l) when is_integer(imm) and imm > 0,
    do: {:ok, insn8(0x97, reg!(dst), 0, 0, imm)}

  # Memory load/store and atomic add
  defp encode_insn({:ldx_mem, sz, dst, src, off}, _s, _l),
    do: {:ok, insn8(ldx_op!(sz), reg!(dst), reg!(src), off, 0)}

  defp encode_insn({:stx_mem, sz, dst, src, off}, _s, _l),
    do: {:ok, insn8(stx_op!(sz), reg!(dst), reg!(src), off, 0)}

  defp encode_insn({:st_mem, sz, dst, off, imm}, _s, _l),
    do: {:ok, insn8(st_op!(sz), reg!(dst), 0, off, imm)}

  defp encode_insn({:atomic_add64, dst, off, src}, _s, _l),
    do: {:ok, insn8(0xDB, reg!(dst), reg!(src), off, 0)}

  defp encode_insn({:atomic_add32, dst, off, src}, _s, _l),
    do: {:ok, insn8(0xC3, reg!(dst), reg!(src), off, 0)}

  # Jumps
  defp encode_insn({:ja, label}, slot, labels) do
    with {:ok, rel} <- label_rel_offset(label, slot, labels) do
      {:ok, insn8(0x05, 0, 0, rel, 0)}
    end
  end

  defp encode_insn({op, dst, rhs, label}, slot, labels)
       when op in [
              :jeq64,
              :jne64,
              :jgt64,
              :jge64,
              :jlt64,
              :jle64,
              :jsgt64,
              :jsge64,
              :jslt64,
              :jsle64,
              :jeq32,
              :jne32,
              :jgt32,
              :jge32,
              :jlt32,
              :jle32,
              :jsgt32,
              :jsge32,
              :jslt32,
              :jsle32
            ] do
    with {:ok, rel} <- label_rel_offset(label, slot, labels) do
      {imm_op, reg_op} = jmp_ops!(op)

      if is_atom(rhs) do
        {:ok, insn8(reg_op, reg!(dst), reg!(rhs), rel, 0)}
      else
        {:ok, insn8(imm_op, reg!(dst), 0, rel, rhs)}
      end
    end
  end

  defp encode_insn(other, _slot, _labels), do: {:error, {:unsupported_instruction, other}}

  defp label_rel_offset(label, slot, labels) do
    case Map.fetch(labels, label) do
      {:ok, target} -> {:ok, target - slot - 1}
      :error -> {:error, {:unknown_label, label}}
    end
  end

  defp insn8(opcode, dst, src, off, imm) do
    regs = (src &&& 0xF) <<< 4 ||| (dst &&& 0xF)
    <<opcode::8, regs::8, off::little-signed-16, imm::little-signed-32>>
  end

  defp encode_ld_imm64(dst, src, imm64) do
    lo = imm64 &&& 0xFFFF_FFFF
    hi = imm64 >>> 32 &&& 0xFFFF_FFFF
    regs = (src &&& 0xF) <<< 4 ||| (dst &&& 0xF)

    <<0x18::8, regs::8, 0::little-16, lo::little-unsigned-32, 0::8, 0::8, 0::little-16,
      hi::little-unsigned-32>>
  end

  defp reg!(r), do: Map.fetch!(@registers, r)

  defp ldx_op!(:b), do: 0x71
  defp ldx_op!(:h), do: 0x69
  defp ldx_op!(:w), do: 0x61
  defp ldx_op!(:dw), do: 0x79

  defp stx_op!(:b), do: 0x73
  defp stx_op!(:h), do: 0x6B
  defp stx_op!(:w), do: 0x63
  defp stx_op!(:dw), do: 0x7B

  defp st_op!(:b), do: 0x72
  defp st_op!(:h), do: 0x6A
  defp st_op!(:w), do: 0x62
  defp st_op!(:dw), do: 0x7A

  defp jmp_ops!(:jeq64), do: {0x15, 0x1D}
  defp jmp_ops!(:jne64), do: {0x55, 0x5D}
  defp jmp_ops!(:jgt64), do: {0x25, 0x2D}
  defp jmp_ops!(:jge64), do: {0x35, 0x3D}
  defp jmp_ops!(:jlt64), do: {0xA5, 0xAD}
  defp jmp_ops!(:jle64), do: {0xB5, 0xBD}
  defp jmp_ops!(:jsgt64), do: {0x65, 0x6D}
  defp jmp_ops!(:jsge64), do: {0x75, 0x7D}
  defp jmp_ops!(:jslt64), do: {0xC5, 0xCD}
  defp jmp_ops!(:jsle64), do: {0xD5, 0xDD}

  defp jmp_ops!(:jeq32), do: {0x16, 0x1E}
  defp jmp_ops!(:jne32), do: {0x56, 0x5E}
  defp jmp_ops!(:jgt32), do: {0x26, 0x2E}
  defp jmp_ops!(:jge32), do: {0x36, 0x3E}
  defp jmp_ops!(:jlt32), do: {0xA6, 0xAE}
  defp jmp_ops!(:jle32), do: {0xB6, 0xBE}
  defp jmp_ops!(:jsgt32), do: {0x66, 0x6E}
  defp jmp_ops!(:jsge32), do: {0x76, 0x7E}
  defp jmp_ops!(:jslt32), do: {0xC6, 0xCE}
  defp jmp_ops!(:jsle32), do: {0xD6, 0xDE}

  # ==================== Multi-Program BTF & BTF.ext Builder ====================

  defp build_btf_multi(sec_groups, license_len, maps) do
    st = %{bin: <<0>>, map: %{"" => 0}}
    types = []
    next_id = 1

    # Base integer types
    {st, int_off} = btf_str(st, "int")
    {id_int, types, next_id} = btf_add_int(types, next_id, int_off, 4, @btf_int_signed, 32)

    {st, u32_off} = btf_str(st, "__u32")
    {id_u32, types, next_id} = btf_add_int(types, next_id, u32_off, 4, 0, 32)

    {st, u64_off} = btf_str(st, "__u64")
    {id_u64, types, next_id} = btf_add_int(types, next_id, u64_off, 8, 0, 64)

    {st, u16_off} = btf_str(st, "__u16")
    {id_u16, types, next_id} = btf_add_int(types, next_id, u16_off, 2, 0, 16)

    {st, u8_off} = btf_str(st, "__u8")
    {id_u8, types, next_id} = btf_add_int(types, next_id, u8_off, 1, 0, 8)

    {st, char_off} = btf_str(st, "char")
    {id_char, types, next_id} = btf_add_int(types, next_id, char_off, 1, @btf_int_signed, 8)

    {st, arr_sz_off} = btf_str(st, "__ARRAY_SIZE_TYPE__")
    {id_arr_sz, types, next_id} = btf_add_int(types, next_id, arr_sz_off, 4, 0, 32)

    # Void pointer for ctx argument
    {id_void_ptr, types, next_id} = btf_add_ptr(types, next_id, 0)
    {st, ctx_off} = btf_str(st, "ctx")

    # Emit FUNC_PROTO + FUNC for every program across all sections
    {st, types, next_id, func_info_sections} =
      Enum.reduce(sec_groups, {st, types, next_id, []}, fn sec, {st, types, nid, fis_acc} ->
        {st, sec_btf_off} = btf_str(st, sec.section)

        {st, types, nid, recs} =
          Enum.reduce(sec.programs, {st, types, nid, []}, fn p, {st, types, nid, r_acc} ->
            {id_proto, types, nid} =
              btf_add_func_proto(types, nid, id_int, [{ctx_off, id_void_ptr}])

            {st, prog_off} = btf_str(st, p.name)
            {id_func, types, nid} = btf_add_func(types, nid, prog_off, id_proto, @btf_func_global)
            {st, types, nid, [{p.sec_byte_off, id_func} | r_acc]}
          end)

        fis = %{sec_btf_off: sec_btf_off, records: Enum.reverse(recs)}
        {st, types, nid, [fis | fis_acc]}
      end)

    func_info_sections = Enum.reverse(func_info_sections)

    # License VAR + DATASEC("license")
    {id_lic_arr, types, next_id} = btf_add_array(types, next_id, id_char, id_arr_sz, license_len)
    {st, lic_var_off} = btf_str(st, "_license")

    {id_lic_var, types, next_id} =
      btf_add_var(types, next_id, lic_var_off, id_lic_arr, @btf_var_global_allocated)

    {st, lic_sec_off} = btf_str(st, "license")

    {_id_lic_sec, types, next_id} =
      btf_add_datasec(types, next_id, lic_sec_off, license_len, [{id_lic_var, 0, license_len}])

    base_types = %{u8: id_u8, u16: id_u16, u32: id_u32, u64: id_u64, int: id_int}

    # Optional LPM IPv4 key struct (emitted only when at least one map uses :lpm_ipv4)
    has_lpm_ipv4 =
      Enum.any?(maps, fn m ->
        Map.get(m, :key_type) == :lpm_ipv4 or
          (Map.get(m, :type) == :lpm_trie and is_nil(Map.get(m, :key_type)))
      end)

    {st, types, next_id, base_types} =
      if has_lpm_ipv4 do
        {st, s_off} = btf_str(st, "refract_lpm_v4")
        {st, p_off} = btf_str(st, "prefixlen")
        {st, d_off} = btf_str(st, "addr")

        {id_lpm, types, next_id} =
          btf_add_struct(types, next_id, s_off, 8, [{p_off, id_u32, 0}, {d_off, id_u32, 32}])

        {st, types, next_id, Map.put(base_types, :lpm_ipv4, id_lpm)}
      else
        {st, types, next_id, base_types}
      end

    # BTF-defined maps (if any)
    {st, types, _next_id, map_layout} =
      if maps == [] do
        {st, types, next_id, []}
      else
        {st, types, next_id, var_entries, offset} =
          Enum.reduce(maps, {st, types, next_id, [], 0}, fn m, {st, types, nid, acc, off} ->
            {st, types, nid, var_id, struct_sz} =
              btf_add_map_def(st, types, nid, m, base_types, id_arr_sz)

            entry = %{name: m.name, var_id: var_id, offset: off, size: struct_sz}
            {st, types, nid, [entry | acc], off + struct_sz}
          end)

        var_entries = Enum.reverse(var_entries)
        {st, maps_sec_off} = btf_str(st, ".maps")
        secinfos = Enum.map(var_entries, fn e -> {e.var_id, e.offset, e.size} end)

        {_id_maps_sec, types, next_id} =
          btf_add_datasec(types, next_id, maps_sec_off, offset, secinfos)

        {st, types, next_id, var_entries}
      end

    types_bin = types |> Enum.reverse() |> IO.iodata_to_binary()
    str_bin = st.bin

    header =
      <<@btf_magic::little-16, 1::8, 0::8, 24::little-32, 0::little-32,
        byte_size(types_bin)::little-32, byte_size(types_bin)::little-32,
        byte_size(str_bin)::little-32>>

    # .BTF.ext func_info subsection: single rec_size=8 followed by one btf_ext_info_sec per section
    func_info_body =
      IO.iodata_to_binary([
        <<8::little-32>>,
        Enum.map(func_info_sections, fn %{sec_btf_off: sec_off, records: recs} ->
          [
            <<sec_off::little-32, length(recs)::little-32>>,
            Enum.map(recs, fn {insn_byte_off, func_id} ->
              <<insn_byte_off::little-32, func_id::little-32>>
            end)
          ]
        end)
      ])

    fi_len = byte_size(func_info_body)

    btf_ext_header =
      <<@btf_magic::little-16, 1::8, 0::8, 32::little-32, 0::little-32, fi_len::little-32,
        fi_len::little-32, 0::little-32, fi_len::little-32, 0::little-32>>

    btf_ext_bin = btf_ext_header <> func_info_body

    {header <> types_bin <> str_bin, btf_ext_bin, map_layout}
  end

  defp btf_add_map_def(st, types, nid, m, base_types, id_arr_sz) do
    map_type_id =
      case m.type do
        n when is_integer(n) -> n
        a when is_atom(a) -> Map.fetch!(@map_types, a)
      end

    max_entries = Map.fetch!(m, :max_entries)
    map_flags = Map.get(m, :map_flags, 0)

    # __uint(type, map_type_id)
    {id_type_arr, types, nid} = btf_add_array(types, nid, base_types.u32, id_arr_sz, map_type_id)
    {id_type_ptr, types, nid} = btf_add_ptr(types, nid, id_type_arr)

    # __uint(max_entries, max_entries)
    {id_max_arr, types, nid} = btf_add_array(types, nid, base_types.u32, id_arr_sz, max_entries)
    {id_max_ptr, types, nid} = btf_add_ptr(types, nid, id_max_arr)

    {st, type_field_off} = btf_str(st, "type")
    {st, max_field_off} = btf_str(st, "max_entries")

    {st, types, nid, members} =
      if map_type_id == @map_types.ringbuf do
        {st, types, nid, [{type_field_off, id_type_ptr, 0}, {max_field_off, id_max_ptr, 64}]}
      else
        {key_btf_id, st, types, nid} =
          resolve_btf_type!(Map.get(m, :key_type, :u32), st, types, nid, base_types, id_arr_sz)

        {val_btf_id, st, types, nid} =
          resolve_btf_type!(Map.get(m, :value_type, :u64), st, types, nid, base_types, id_arr_sz)

        {id_key_ptr, types, nid} = btf_add_ptr(types, nid, key_btf_id)
        {id_val_ptr, types, nid} = btf_add_ptr(types, nid, val_btf_id)
        {st, key_field_off} = btf_str(st, "key")
        {st, val_field_off} = btf_str(st, "value")

        {st, types, nid,
         [
           {type_field_off, id_type_ptr, 0},
           {max_field_off, id_max_ptr, 64},
           {key_field_off, id_key_ptr, 128},
           {val_field_off, id_val_ptr, 192}
         ]}
      end

    {st, types, nid, members} =
      if is_integer(map_flags) and map_flags > 0 do
        {id_flags_arr, types, nid} =
          btf_add_array(types, nid, base_types.u32, id_arr_sz, map_flags)

        {id_flags_ptr, types, nid} = btf_add_ptr(types, nid, id_flags_arr)
        {st, flags_field_off} = btf_str(st, "map_flags")
        bit_off = length(members) * 64
        {st, types, nid, members ++ [{flags_field_off, id_flags_ptr, bit_off}]}
      else
        {st, types, nid, members}
      end

    struct_sz = length(members) * 8
    {id_struct, types, nid} = btf_add_struct(types, nid, 0, struct_sz, members)
    {st, map_name_off} = btf_str(st, m.name)

    {id_var, types, nid} =
      btf_add_var(types, nid, map_name_off, id_struct, @btf_var_global_allocated)

    {st, types, nid, id_var, struct_sz}
  end

  defp resolve_btf_type!({:lpm_bytes, n}, st, types, nid, base_types, id_arr_sz)
       when is_integer(n) and n > 0 do
    {id_data_arr, types, nid} = btf_add_array(types, nid, base_types.u8, id_arr_sz, n)
    {st, s_off} = btf_str(st, "refract_lpm_bytes_#{n}")
    {st, p_off} = btf_str(st, "prefixlen")
    {st, d_off} = btf_str(st, "data")

    {id_struct, types, nid} =
      btf_add_struct(types, nid, s_off, 4 + n, [
        {p_off, base_types.u32, 0},
        {d_off, id_data_arr, 32}
      ])

    {id_struct, st, types, nid}
  end

  defp resolve_btf_type!({:bytes, n}, st, types, nid, base_types, id_arr_sz)
       when is_integer(n) and n > 0 do
    {id_arr, types, nid} = btf_add_array(types, nid, base_types.u8, id_arr_sz, n)
    {id_arr, st, types, nid}
  end

  defp resolve_btf_type!(kind, st, types, nid, base_types, _id_arr_sz) do
    {Map.fetch!(base_types, kind), st, types, nid}
  end

  defp btf_str(%{bin: bin, map: map} = st, str) do
    case Map.fetch(map, str) do
      {:ok, off} ->
        {st, off}

      :error ->
        off = byte_size(bin)
        {%{bin: bin <> str <> <<0>>, map: Map.put(map, str, off)}, off}
    end
  end

  defp btf_info(kind, vlen, kflag \\ 0) do
    kflag <<< 31 ||| (kind &&& 0x1F) <<< 24 ||| (vlen &&& 0xFFFF)
  end

  defp btf_add_int(types, nid, name_off, size, encoding, bits) do
    int_data = (encoding &&& 0xF) <<< 24 ||| (bits &&& 0xFF)

    rec =
      <<name_off::little-32, btf_info(@btf_kind_int, 0)::little-32, size::little-32,
        int_data::little-32>>

    {nid, [rec | types], nid + 1}
  end

  defp btf_add_ptr(types, nid, target_id) do
    rec = <<0::little-32, btf_info(@btf_kind_ptr, 0)::little-32, target_id::little-32>>
    {nid, [rec | types], nid + 1}
  end

  defp btf_add_array(types, nid, elem_type, index_type, nelems) do
    rec =
      <<0::little-32, btf_info(@btf_kind_array, 0)::little-32, 0::little-32, elem_type::little-32,
        index_type::little-32, nelems::little-32>>

    {nid, [rec | types], nid + 1}
  end

  defp btf_add_struct(types, nid, name_off, size, members) do
    hdr =
      <<name_off::little-32, btf_info(@btf_kind_struct, length(members))::little-32,
        size::little-32>>

    body =
      Enum.map(members, fn {moff, mtype, bit_off} ->
        <<moff::little-32, mtype::little-32, bit_off::little-32>>
      end)

    {nid, [[hdr | body] | types], nid + 1}
  end

  defp btf_add_func_proto(types, nid, ret_type, params) do
    hdr =
      <<0::little-32, btf_info(@btf_kind_func_proto, length(params))::little-32,
        ret_type::little-32>>

    body =
      Enum.map(params, fn {poff, ptype} ->
        <<poff::little-32, ptype::little-32>>
      end)

    {nid, [[hdr | body] | types], nid + 1}
  end

  defp btf_add_func(types, nid, name_off, proto_id, linkage) do
    rec =
      <<name_off::little-32, btf_info(@btf_kind_func, linkage)::little-32, proto_id::little-32>>

    {nid, [rec | types], nid + 1}
  end

  defp btf_add_var(types, nid, name_off, type_id, linkage) do
    rec =
      <<name_off::little-32, btf_info(@btf_kind_var, 0)::little-32, type_id::little-32,
        linkage::little-32>>

    {nid, [rec | types], nid + 1}
  end

  defp btf_add_datasec(types, nid, name_off, size, secinfos) do
    hdr =
      <<name_off::little-32, btf_info(@btf_kind_datasec, length(secinfos))::little-32,
        size::little-32>>

    body =
      Enum.map(secinfos, fn {var_id, off, sz} ->
        <<var_id::little-32, off::little-32, sz::little-32>>
      end)

    {nid, [[hdr | body] | types], nid + 1}
  end

  # ==================== Multi-Program ELF64 Relocatable Builder ====================

  defp build_elf_multi(compiled_progs, license, maps) do
    license_bin = license <> <<0>>
    sec_groups = group_programs_by_section(compiled_progs)

    {btf_bin, btf_ext_bin, map_layout} =
      build_btf_multi(sec_groups, byte_size(license_bin), maps)

    has_maps = map_layout != []

    maps_bin =
      if has_maps do
        total = Enum.reduce(map_layout, 0, fn e, acc -> acc + e.size end)
        :binary.copy(<<0>>, total)
      else
        <<>>
      end

    # Section indices:
    # 0: NULL
    # 1..K: executable program sections
    # K+1: license
    # K+2: .BTF
    # K+3: .BTF.ext
    # optional: .maps
    # optional: .rel<sec> for each program section with relocs
    # final 3: .symtab, .strtab, .shstrtab
    {sec_groups_with_idx, next_idx} =
      Enum.map_reduce(sec_groups, 1, fn sec, idx ->
        {Map.put(sec, :sec_idx, idx), idx + 1}
      end)

    lic_idx = next_idx
    idx = next_idx + 3

    {maps_idx, idx} = if has_maps, do: {idx, idx + 1}, else: {nil, idx}

    rel_secs = Enum.filter(sec_groups_with_idx, fn s -> s.relocs != [] end)
    idx = idx + length(rel_secs)

    symtab_idx = idx
    strtab_idx = idx + 1
    shstrtab_idx = idx + 2

    # Build .strtab + .symtab
    # Symbol 0: null (LOCAL)
    # Symbol 1..P: program GLOBAL FUNC symbols
    # Next: _license GLOBAL OBJECT
    # Remaining: maps GLOBAL OBJECT
    str = %{bin: <<0>>, map: %{"" => 0}}

    {str, prog_syms} =
      Enum.reduce(sec_groups_with_idx, {str, []}, fn sec, {st, syms} ->
        Enum.reduce(sec.programs, {st, syms}, fn p, {st, syms} ->
          {st, off} = btf_str(st, p.name)

          sym =
            elf64_sym(
              off,
              sym_info(@stb_global, @stt_func),
              sec.sec_idx,
              p.sec_byte_off,
              byte_size(p.code_bin)
            )

          {st, [sym | syms]}
        end)
      end)

    prog_syms = Enum.reverse(prog_syms)

    {str, lic_sym_off} = btf_str(str, "_license")

    lic_sym =
      elf64_sym(
        lic_sym_off,
        sym_info(@stb_global, @stt_object),
        lic_idx,
        0,
        byte_size(license_bin)
      )

    first_map_sym_idx = 1 + length(prog_syms) + 1

    {str, map_syms, map_sym_indices} =
      Enum.reduce(map_layout, {str, [], %{}, first_map_sym_idx}, fn e,
                                                                    {st, syms, idx_map, sym_i} ->
        {st, off} = btf_str(st, e.name)
        sym = elf64_sym(off, sym_info(@stb_global, @stt_object), maps_idx, e.offset, e.size)
        {st, [sym | syms], Map.put(idx_map, e.name, sym_i), sym_i + 1}
      end)
      |> then(fn {st, syms, idx_map, _} -> {st, Enum.reverse(syms), idx_map} end)

    strtab_bin = str.bin

    symtab_bin =
      IO.iodata_to_binary([
        elf64_sym(0, 0, 0, 0, 0),
        prog_syms,
        lic_sym,
        map_syms
      ])

    prog_sec_specs =
      Enum.map(sec_groups_with_idx, fn sec ->
        %{
          name: sec.section,
          type: @sht_progbits,
          flags: @shf_alloc ||| @shf_execinstr,
          link: 0,
          info: 0,
          align: 8,
          entsize: 0,
          data: sec.code_bin
        }
      end)

    rel_sec_specs =
      Enum.map(rel_secs, fn sec ->
        rel_bin =
          sec.relocs
          |> Enum.map(fn %{offset: off, map_name: mname} ->
            sym_i = Map.fetch!(map_sym_indices, mname)
            r_info = sym_i <<< 32 ||| @r_bpf_64_64
            <<off::little-64, r_info::little-64>>
          end)
          |> IO.iodata_to_binary()

        %{
          name: ".rel" <> sec.section,
          type: @sht_rel,
          flags: @shf_info_link,
          link: symtab_idx,
          info: sec.sec_idx,
          align: 8,
          entsize: 16,
          data: rel_bin
        }
      end)

    sec_specs =
      prog_sec_specs ++
        [
          %{
            name: "license",
            type: @sht_progbits,
            flags: @shf_alloc ||| @shf_write,
            link: 0,
            info: 0,
            align: 1,
            entsize: 0,
            data: license_bin
          },
          %{
            name: ".BTF",
            type: @sht_progbits,
            flags: 0,
            link: 0,
            info: 0,
            align: 4,
            entsize: 0,
            data: btf_bin
          },
          %{
            name: ".BTF.ext",
            type: @sht_progbits,
            flags: 0,
            link: 0,
            info: 0,
            align: 4,
            entsize: 0,
            data: btf_ext_bin
          }
        ] ++
        if(has_maps,
          do: [
            %{
              name: ".maps",
              type: @sht_progbits,
              flags: @shf_alloc ||| @shf_write,
              link: 0,
              info: 0,
              align: 8,
              entsize: 0,
              data: maps_bin
            }
          ],
          else: []
        ) ++
        rel_sec_specs ++
        [
          %{
            name: ".symtab",
            type: @sht_symtab,
            flags: 0,
            link: strtab_idx,
            info: 1,
            align: 8,
            entsize: 24,
            data: symtab_bin
          },
          %{
            name: ".strtab",
            type: @sht_strtab,
            flags: 0,
            link: 0,
            info: 0,
            align: 1,
            entsize: 0,
            data: strtab_bin
          },
          %{
            name: ".shstrtab",
            type: @sht_strtab,
            flags: 0,
            link: 0,
            info: 0,
            align: 1,
            entsize: 0,
            data: <<>>
          }
        ]

    # Build .shstrtab
    {shstr, name_offs} =
      Enum.reduce(sec_specs, {%{bin: <<0>>, map: %{"" => 0}}, []}, fn s, {st, offs} ->
        {st, off} = btf_str(st, s.name)
        {st, [off | offs]}
      end)

    shstrtab_bin = shstr.bin
    name_offs = Enum.reverse(name_offs)

    sec_specs =
      List.update_at(sec_specs, -1, fn s -> %{s | data: shstrtab_bin} end)

    # Lay out section data starting right after 64-byte ELF header
    {data_chunks, shdrs, end_off} =
      Enum.zip(sec_specs, name_offs)
      |> Enum.reduce({[], [elf64_shdr_null()], 64}, fn {s, name_off}, {chunks, hdrs, off} ->
        aligned_off = align_up(off, max(s.align, 1))
        pad = :binary.copy(<<0>>, aligned_off - off)
        sz = byte_size(s.data)

        shdr =
          elf64_shdr(
            name_off,
            s.type,
            s.flags,
            aligned_off,
            sz,
            s.link,
            s.info,
            s.align,
            s.entsize
          )

        {[s.data, pad | chunks], [shdr | hdrs], aligned_off + sz}
      end)

    shoff = align_up(end_off, 8)
    shoff_pad = :binary.copy(<<0>>, shoff - end_off)
    shnum = length(sec_specs) + 1

    ehdr =
      <<0x7F, "ELF", 2::8, 1::8, 1::8, 0::8, 0::64, @et_rel::little-16, @em_bpf::little-16,
        1::little-32, 0::little-64, 0::little-64, shoff::little-64, 0::little-32, 64::little-16,
        0::little-16, 0::little-16, 64::little-16, shnum::little-16, shstrtab_idx::little-16>>

    IO.iodata_to_binary([
      ehdr,
      Enum.reverse(data_chunks),
      shoff_pad,
      Enum.reverse(shdrs)
    ])
  end

  defp group_programs_by_section(compiled_progs) do
    {order, grouped} =
      Enum.reduce(compiled_progs, {[], %{}}, fn p, {ord, acc} ->
        if Map.has_key?(acc, p.section) do
          {ord, Map.update!(acc, p.section, &[p | &1])}
        else
          {[p.section | ord], Map.put(acc, p.section, [p])}
        end
      end)

    order
    |> Enum.reverse()
    |> Enum.map(fn sec_name ->
      progs = grouped |> Map.fetch!(sec_name) |> Enum.reverse()

      {placed_progs, code_parts, relocs, _off} =
        Enum.reduce(progs, {[], [], [], 0}, fn p, {p_acc, c_acc, r_acc, off} ->
          shifted_relocs = Enum.map(p.relocs, fn r -> %{r | offset: r.offset + off} end)
          placed = Map.put(p, :sec_byte_off, off)

          {[placed | p_acc], [p.code_bin | c_acc], [shifted_relocs | r_acc],
           off + byte_size(p.code_bin)}
        end)

      %{
        section: sec_name,
        programs: Enum.reverse(placed_progs),
        code_bin: code_parts |> Enum.reverse() |> IO.iodata_to_binary(),
        relocs: relocs |> Enum.reverse() |> List.flatten()
      }
    end)
  end

  defp sym_info(bind, type), do: (bind &&& 0xF) <<< 4 ||| (type &&& 0xF)

  defp elf64_sym(name_off, info, shndx, value, size) do
    <<name_off::little-32, info::8, 0::8, shndx::little-16, value::little-64, size::little-64>>
  end

  defp elf64_shdr_null do
    :binary.copy(<<0>>, 64)
  end

  defp elf64_shdr(name, type, flags, offset, size, link, info, addralign, entsize) do
    <<name::little-32, type::little-32, flags::little-64, 0::little-64, offset::little-64,
      size::little-64, link::little-32, info::little-32, addralign::little-64,
      entsize::little-64>>
  end

  defp align_up(val, align) when align <= 1, do: val

  defp align_up(val, align) do
    rem_v = rem(val, align)
    if rem_v == 0, do: val, else: val + (align - rem_v)
  end
end
