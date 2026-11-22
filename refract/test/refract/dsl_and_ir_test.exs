defmodule Refract.DslAndIrTest do
  use ExUnit.Case, async: true

  alias Refract.Disasm
  alias Refract.IR
  alias Refract.IR.MapDef
  alias Refract.IR.Op
  alias Refract.IR.Program

  defmodule CustomAuditPlug do
    use Refract.Plug

    @impl Refract.Plug
    def init(opts) do
      %{
        counter: Keyword.fetch!(opts, :counter),
        ports: Keyword.fetch!(opts, :ports)
      }
    end

    @impl Refract.Plug
    def maps(%{counter: cnt}) do
      [IR.counter_map(cnt, type: :percpu_array, max_entries: 1)]
    end

    @impl Refract.Plug
    def ir(%{counter: cnt, ports: ports}) do
      [
        %Op{
          op: :match_l4_port,
          args: %{
            proto: :udp,
            direction: :dport,
            ports: ports,
            action: :drop,
            count: cnt,
            emit: nil
          },
          plug: __MODULE__,
          desc: "custom audit drop UDP #{inspect(ports)}"
        }
      ]
    end
  end

  defmodule EdgeGateway do
    use Refract

    counter(:blocked_dns)
    counter(:traffic, bytes: true)
    counter(:openat_hits)
    blocklist(:bad_ips, type: :lpm_ipv4, max_entries: 10_000)
    blocklist(:exact_ips, type: :lru_hash, max_entries: 4_096)
    stream(:alerts, ringbuf_kb: 256)

    xdp :ingress do
      plug(Refract.Plugs.CountPackets, map: :traffic, bytes: true)
      plug(Refract.Plugs.DropInvalid)
      drop(ipv4(src_in: :bad_ips), count: :blocked_dns)
      drop(ipv4(src_in: :exact_ips), count: :blocked_dns)
      drop(udp(dport: 53), count: :blocked_dns, emit: :alerts)
      pass(tcp(dport: 443))
      plug(Refract.Plugs.SampleRingBuf, stream: :alerts, every: 4)
      default(:pass)
    end

    tcx :egress, direction: :egress do
      drop(tcp(dport: 25), count: :blocked_dns)
      default(:pass)
    end

    trace :openat, "syscalls/sys_enter_openat" do
      plug(Refract.Plugs.CountTracepoint, map: :openat_hits)
    end
  end

  defmodule DualXdpModule do
    use Refract

    counter(:a_cnt)
    counter(:b_cnt)

    xdp :first do
      plug(Refract.Plugs.CountPackets, map: :a_cnt)
      default(:pass)
    end

    xdp :second do
      plug(Refract.Plugs.CountPackets, map: :b_cnt)
      default(:drop)
    end
  end

  defmodule CustomPlugGateway do
    use Refract

    xdp :ingress do
      plug(CustomAuditPlug, counter: :custom_drops, ports: [5353, 1900])
      default(:pass)
    end
  end

  test "use Refract AOT-compiles multi-hook ELF64 with shared maps, BTF, BTF.ext, and hidden drop counter" do
    elf = EdgeGateway.__refract__(:elf)
    ir = EdgeGateway.__refract__(:ir)
    meta = EdgeGateway.__refract__(:meta)
    maps = EdgeGateway.__refract__(:maps)
    programs = EdgeGateway.__refract__(:programs)
    source_map = EdgeGateway.__refract__(:source_map)

    assert <<0x7F, "ELF", 2, 1, 1, 0, _pad::64, 1::little-16, 247::little-16, _::binary>> = elf
    assert length(programs) == 3

    assert Enum.map(programs, & &1.section) == [
             "xdp",
             "tcx/egress",
             "tracepoint/syscalls/sys_enter_openat"
           ]

    # Hidden RingBuf drop counter is auto-injected as PERCPU_ARRAY (4B key, 8B val, 1 entry)
    drop_map = Enum.find(maps, &(&1.name == "__refract_rb_drops_alerts"))

    assert %MapDef{kind: :percpu_array, key_size: 4, value_size: 8, max_entries: 1, hidden: true} =
             drop_map

    # LPM_TRIE map carries BPF_F_NO_PREALLOC (map_flags: 1) and 8B key
    lpm_map = Enum.find(maps, &(&1.name == "bad_ips"))
    assert %MapDef{kind: :lpm_trie, key_size: 8, value_size: 4, map_flags: 1} = lpm_map

    # Structural ELF checks: sections, symbols, relocations, BTF, BTF.ext
    sections = parse_elf_sections(elf)
    sec_names = Enum.map(sections, & &1.name)

    for expected_sec <- [
          "xdp",
          "tcx/egress",
          "tracepoint/syscalls/sys_enter_openat",
          "license",
          ".BTF",
          ".BTF.ext",
          ".maps",
          ".relxdp",
          ".reltcx/egress",
          ".reltracepoint/syscalls/sys_enter_openat",
          ".symtab",
          ".strtab",
          ".shstrtab"
        ] do
      assert expected_sec in sec_names, "missing ELF section #{expected_sec}"
    end

    assert :binary.match(elf, "GPL\0") != :nomatch
    assert :binary.match(elf, "map_flags\0") != :nomatch
    assert :binary.match(elf, "refract_lpm_v4\0") != :nomatch
    assert :binary.match(elf, "__refract_rb_drops_alerts\0") != :nomatch
    assert :binary.match(elf, "__refract_sample_cnt\0") != :nomatch

    # Extracted executable programs match compiled instruction counts
    assert {:ok, extracted} = Disasm.extract_elf_programs(elf)
    assert Enum.map(extracted, & &1.name) == ["xdp_ingress", "tcx_egress", "tp_openat"]

    for prog <- extracted do
      assert rem(byte_size(prog.code), 8) == 0
    end

    assert meta.insn_counts.ingress == div(byte_size(Enum.at(extracted, 0).code), 8)
    assert meta.insn_counts.egress == div(byte_size(Enum.at(extracted, 1).code), 8)
    assert meta.insn_counts.openat == div(byte_size(Enum.at(extracted, 2).code), 8)

    # TCX program loads __sk_buff.data (+76 = 0x4c) and data_end (+80 = 0x50) and returns TCX_PASS (0) / TCX_DROP (2)
    tcx_code = Enum.at(extracted, 1).code
    assert :binary.match(tcx_code, <<0x61, 0x67, 76::little-16, 0::little-32>>) != :nomatch
    assert :binary.match(tcx_code, <<0x61, 0x68, 80::little-16, 0::little-32>>) != :nomatch

    assert :binary.match(tcx_code, <<0xB4, 0x00, 0::little-16, 0::little-32, 0x95, 0::56>>) !=
             :nomatch

    assert :binary.match(tcx_code, <<0xB4, 0x00, 0::little-16, 2::little-32, 0x95, 0::56>>) !=
             :nomatch

    # Source map records file + line + plug for every program
    assert Map.has_key?(source_map, "xdp_ingress")
    assert Map.has_key?(source_map, "tcx_egress")
    assert Map.has_key?(source_map, "tp_openat")

    assert Enum.any?(
             Map.values(source_map["xdp_ingress"]),
             &(&1.plug == Refract.Plugs.DropUDP and is_integer(&1.line))
           )

    # inspect_ir/1 produces structured introspection output
    summary = Refract.inspect_ir(EdgeGateway)
    assert summary.module == EdgeGateway
    assert length(summary.programs) == 3
    assert %IR.Module{} = ir
  end

  test "concatenates multiple programs in the same ELF section with valid BTF.ext byte offsets" do
    elf = DualXdpModule.__refract__(:elf)
    assert {:ok, extracted} = Disasm.extract_elf_programs(elf)
    assert length(extracted) == 2
    [first, second] = extracted
    assert first.name == "xdp_first"
    assert second.name == "xdp_second"
    assert first.section == "xdp"
    assert second.section == "xdp"
    assert first.offset == 0
    assert second.offset == first.size

    # Verify .BTF.ext func_info carries 2 records at byte offsets 0 and first.size
    sections = parse_elf_sections(elf)
    btf_ext = Enum.find(sections, &(&1.name == ".BTF.ext"))
    btf_ext_bin = binary_part(elf, btf_ext.offset, btf_ext.size)

    <<0xEB9F::little-16, 1::8, 0::8, 32::little-32, 0::little-32, fi_len::little-32,
      _li_off::little-32, 0::little-32, _cr_off::little-32, 0::little-32,
      fi_body::binary-size(fi_len)>> = btf_ext_bin

    <<8::little-32, _sec_name_off::little-32, 2::little-32, off1::little-32, _id1::little-32,
      off2::little-32, _id2::little-32>> = fi_body

    assert off1 == 0
    assert off2 == first.size
  end

  test "shared header parse fusion emits packet bounds checks once regardless of plug count" do
    # Counter-only pipeline needs zero packet bounds checks
    {:ok, counter_only} =
      Refract.compile_pipeline([{Refract.Plugs.CountPackets, map: :pkt_cnt}], hook: :xdp)

    assert IR.analyze_headers(hd(counter_only.ir.programs)).max_level == :none
    {:ok, [counter_prog]} = Disasm.extract_elf_programs(counter_only.elf)
    {:ok, counter_insns} = Disasm.decode(counter_prog.code)
    refute Enum.any?(counter_insns, &(&1.opcode == 0x2D))

    # Multi-plug L4 pipeline parses Eth/IPv4/L4 ONCE: exactly 3 packet pointer JGT checks (14B, 34B, l4+4)
    {:ok, fused} =
      Refract.compile_pipeline(
        [
          Refract.Plugs.DropInvalid,
          {Refract.Plugs.DropUDP, ports: [53, 123]},
          {Refract.Plugs.DropTCP, ports: [23, 25]},
          {Refract.Plugs.PassTCP, ports: [443]},
          {Refract.Plugs.PassUDP, ports: [443]}
        ],
        hook: :xdp
      )

    {:ok, [fused_prog]} = Disasm.extract_elf_programs(fused.elf)
    {:ok, fused_insns} = Disasm.decode(fused_prog.code)
    pkt_bounds_checks = Enum.count(fused_insns, &(&1.opcode == 0x2D))
    assert pkt_bounds_checks == 3
  end

  test "compile_debug injects hidden debug RingBuf and drop counter for live tracing" do
    assert {:ok, dbg} = EdgeGateway.compile_debug(sample: 10, ringbuf_kb: 128)
    assert dbg.debug_stream == "__refract_debug_rb"
    assert dbg.debug_drop_counter == "__refract_rb_drops___refract_debug_rb"
    assert :binary.match(dbg.elf, "__refract_debug_rb\0") != :nomatch
    assert :binary.match(dbg.elf, "__refract_rb_drops___refract_debug_rb\0") != :nomatch

    dbg_rb = Enum.find(dbg.ir.maps, &(&1.name == "__refract_debug_rb"))
    assert dbg_rb.kind == :ringbuf
    assert dbg_rb.max_entries == 128 * 1024

    # Tracepoint stack stays 8B under debug_trace (no uninitialized packet cache reads)
    assert dbg.stack_bytes.openat == 8
    assert dbg.stack_bytes.ingress == 24
    assert dbg.stack_bytes.egress == 24
  end

  test "static safety checker enforces 512-byte stack limit, budgets, ports, CIDRs, and map invariants" do
    # 480B extra + 24B base = 504B <= 512B passes
    ok_ir = %IR.Module{
      module: StackOk,
      maps: [IR.counter_map(:c)],
      programs: [
        %Program{
          name: :p,
          hook: :xdp,
          ops: [
            %Op{op: :count_packets, args: %{map: :c}},
            %Op{op: :alloc_stack, args: %{bytes: 504}}
          ]
        }
      ]
    }

    assert {:ok, _} = IR.validate(ok_ir)
    assert IR.stack_bytes(hd(ok_ir.programs), ok_ir) == 512

    # 512B extra + 8B scratch = 520B > 512B fails cleanly
    overflow_ir = %IR.Module{
      module: StackOverflow,
      maps: [IR.counter_map(:c)],
      programs: [
        %Program{
          name: :p,
          hook: :xdp,
          ops: [
            %Op{op: :count_packets, args: %{map: :c}},
            %Op{op: :alloc_stack, args: %{bytes: 512}}
          ]
        }
      ]
    }

    assert {:error, [{:stack_limit_exceeded, :p, 520, 512}]} = IR.validate(overflow_ir)

    assert_raise ArgumentError, ~r/exceeding the 512-byte eBPF limit/, fn ->
      IR.validate!(overflow_ir)
    end

    # Branch & instruction budgets
    assert {:error, errs} = IR.validate(ok_ir, max_instructions: 5, max_branches: 0)
    assert Enum.any?(errs, &match?({:instruction_budget_exceeded, :p, _, 5}, &1))
    assert Enum.any?(errs, &match?({:branch_budget_exceeded, :p, _, 0}, &1))

    # Invalid port, invalid CIDR, undeclared map, incompatible map kind, slot OOB
    bad_ir = %IR.Module{
      module: BadIR,
      maps: [
        IR.counter_map(:tiny_cnt, max_entries: 1),
        IR.stream_map(:alerts, ringbuf_kb: 4),
        IR.blocklist_map(:bl, type: :lpm_ipv4)
      ],
      programs: [
        %Program{
          name: :ingress,
          hook: :xdp,
          ops: [
            %Op{
              op: :match_l4_port,
              args: %{proto: :udp, direction: :dport, ports: [0, 70_000], action: :drop}
            },
            %Op{
              op: :blocklist_lookup,
              args: %{
                map: :bl,
                field: :src,
                action: :drop,
                validate_cidrs: ["10.0.0.0/33", "999.1.1.1/8"]
              }
            },
            %Op{op: :count_packets, args: %{map: :tiny_cnt, slot: 0, bytes: true, byte_slot: 1}},
            %Op{op: :count_packets, args: %{map: :alerts, slot: 0}},
            %Op{op: :emit_ringbuf, args: %{stream: :missing_stream, every: 0}}
          ]
        }
      ]
    }

    assert {:error, bad_errs} = IR.validate(bad_ir)
    assert {:invalid_port, :ingress, 0} in bad_errs
    assert {:invalid_port, :ingress, 70_000} in bad_errs
    assert {:invalid_cidr, :ingress, "10.0.0.0/33"} in bad_errs
    assert {:invalid_cidr, :ingress, "999.1.1.1/8"} in bad_errs
    assert {:counter_slot_out_of_bounds, :ingress, :tiny_cnt, 1, 1} in bad_errs

    assert {:incompatible_map_kind, :ingress, :alerts, :ringbuf, [:percpu_array, :array]} in bad_errs

    assert {:unknown_map, :ingress, :missing_stream} in bad_errs
    assert {:invalid_sample_every, :ingress, 0} in bad_errs

    # Non-power-of-2 RingBuf size and packet op inside tracepoint rejected
    bad_maps_ir = %IR.Module{
      module: BadMaps,
      maps: [
        %MapDef{
          id: :rb,
          name: "rb",
          kind: :ringbuf,
          key_size: 0,
          value_size: 0,
          max_entries: 6000
        }
      ],
      programs: [
        %Program{
          name: :tp,
          hook: {:tracepoint, "syscalls/sys_enter_openat"},
          ops: [%Op{op: :drop_invalid, args: %{}}]
        }
      ]
    }

    assert {:error, m_errs} = IR.validate(bad_maps_ir)
    assert {:invalid_ringbuf_size, "rb", 6000} in m_errs
    assert {:packet_op_in_tracepoint, :tp, :drop_invalid} in m_errs
  end

  test "custom Refract.Plug integrates seamlessly in both use Refract and runtime compile_pipeline" do
    elf = CustomPlugGateway.__refract__(:elf)
    assert :binary.match(elf, "custom_drops\0") != :nomatch

    assert {:ok, dyn} =
             Refract.compile_pipeline([
               Refract.Plugs.DropInvalid,
               {CustomAuditPlug, counter: :custom_drops, ports: [5353]},
               {Refract.Plugs.DropUDP, ports: [53], count: :dns_drops, emit: :alerts}
             ])

    assert <<0x7F, "ELF", _::binary>> = dyn.elf

    assert dyn.elapsed_us < 2_000,
           "expected runtime compile_pipeline < 2 ms, got #{dyn.elapsed_us} us"

    assert Map.has_key?(dyn.source_map, "xdp_pipeline")
    assert Enum.any?(dyn.ir.maps, &(&1.name == "__refract_rb_drops_alerts"))
  end

  # Minimal ELF64 section header parser for structural verification
  defp parse_elf_sections(
         <<0x7F, "ELF", 2::8, 1::8, _::binary-size(34), shoff::little-64, _flags::little-32,
           _ehsz::little-16, _phent::little-16, _phnum::little-16, shent::little-16,
           shnum::little-16, shstrndx::little-16, _::binary>> = elf
       ) do
    raw =
      for i <- 0..(shnum - 1) do
        off = shoff + i * shent

        <<name_off::little-32, type::little-32, flags::little-64, _addr::little-64,
          sec_off::little-64, size::little-64, link::little-32, info::little-32, align::little-64,
          entsize::little-64>> = binary_part(elf, off, 64)

        %{
          idx: i,
          name_off: name_off,
          type: type,
          flags: flags,
          offset: sec_off,
          size: size,
          link: link,
          info: info,
          align: align,
          entsize: entsize
        }
      end

    shstr = Enum.at(raw, shstrndx)
    shstr_bin = binary_part(elf, shstr.offset, shstr.size)

    Enum.map(raw, fn s ->
      rest = binary_part(shstr_bin, s.name_off, byte_size(shstr_bin) - s.name_off)

      name =
        case :binary.match(rest, <<0>>) do
          {len, 1} -> binary_part(rest, 0, len)
          :nomatch -> rest
        end

      Map.put(s, :name, name)
    end)
  end
end
