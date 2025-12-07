defmodule Refract.DiagnosticsAndDisasmTest do
  use ExUnit.Case, async: true

  alias Refract.Compiler.Pure
  alias Refract.Diagnostics
  alias Refract.Disasm

  defmodule DiagGateway do
    use Refract

    counter(:drops)
    stream(:events, ringbuf_kb: 64)

    xdp :ingress do
      plug(Refract.Plugs.DropInvalid)
      drop(udp(dport: 53), count: :drops, emit: :events)
      default(:pass)
    end

    tcx :egress, direction: :egress do
      drop(tcp(dport: 25), count: :drops)
      default(:pass)
    end
  end

  test "Diagnostics maps Linux kernel verifier logs back to exact Elixir Plug and file:line" do
    sm = DiagGateway.__refract__(:source_map)["xdp_ingress"]

    {udp_insn, udp_meta} =
      Enum.find(sm, fn {_idx, m} -> m.plug == Refract.Plugs.DropUDP end)

    verifier_log = """
    0: R1=ctx() R10=fp0
    0: (bf) r6 = r1
    #{udp_insn}: (69) r1 = *(u16 *)(r10 -20)
    invalid access to stack off=-20 size=2 at insn #{udp_insn}
    processed #{udp_insn + 1} insns (limit 1000000)
    """

    formatted = Refract.format_verifier_error(verifier_log, DiagGateway, program: "xdp_ingress")

    assert formatted =~ "Program: xdp_ingress"
    assert formatted =~ "Offending insn: ##{udp_insn}"
    assert formatted =~ "Plug: Refract.Plugs.DropUDP"
    assert formatted =~ "#{udp_meta.file}:#{udp_meta.line}"
    assert formatted =~ "drop UDP dport in [53]"
    assert formatted =~ "<-- [Refract.Plugs.DropUDP"

    # Multi-program selection for tcx_egress
    tcx_sm = DiagGateway.__refract__(:source_map)["tcx_egress"]
    {tcp_insn, tcp_meta} = Enum.find(tcx_sm, fn {_idx, m} -> m.plug == Refract.Plugs.DropTCP end)

    assert {:ok, loc} = Diagnostics.locate_insn(DiagGateway, tcp_insn, program: "tcx_egress")
    assert loc.plug == Refract.Plugs.DropTCP
    assert loc.line == tcp_meta.line

    # Second slot of a 16-byte LD_IMM64 maps cleanly to its owning LD_IMM64 source entry
    single_sm = %{10 => %{plug: Refract.Plugs.Blocklist, file: "gw.ex", line: 42, desc: "lpm"}}
    assert {:ok, slot11} = Diagnostics.locate_insn(single_sm, 11)
    assert slot11.plug == Refract.Plugs.Blocklist
    assert slot11.line == 42
  end

  test "Disasm decodes raw eBPF instructions including 16-byte LD_IMM64 and full multi-program ELFs" do
    # Build raw bytecode containing LD_IMM64 (2 slots), ALU64, LDX, ATOMIC_ADD64, JMP, CALL, EXIT
    raw_bin =
      IO.iodata_to_binary([
        <<0x18, 0x01, 0::little-16, 0x1234::little-32, 0, 0, 0::little-16, 0x0000::little-32>>,
        <<0x85, 0x00, 0::little-16, 1::little-32>>,
        <<0x15, 0x00, 2::little-16, 0::little-32>>,
        <<0xB7, 0x01, 0::little-16, 1::little-32>>,
        <<0xDB, 0x10, 0::little-16, 0::little-32>>,
        <<0xB4, 0x00, 0::little-16, 2::little-32>>,
        <<0x95, 0x00, 0::little-16, 0::little-32>>
      ])

    assert {:ok, decoded} = Disasm.decode(raw_bin)
    assert Enum.map(decoded, & &1.pc) == [0, 2, 3, 4, 5, 6, 7]

    text = Disasm.disasm(raw_bin)
    assert text =~ "0: r1 = 0x1234 ll"
    assert text =~ "2: call bpf_map_lookup_elem (#1)"
    assert text =~ "3: if r0 == 0 goto +2 (pc=6)"
    assert text =~ "5: lock *(u64 *)(r0 + 0) += r1"
    assert text =~ "7: exit"

    # Full module ELF disassembly with inline source-map annotations
    full_disasm = Refract.disasm(DiagGateway)
    assert full_disasm =~ "<xdp_ingress> (section xdp,"
    assert full_disasm =~ "<tcx_egress> (section tcx/egress,"
    assert full_disasm =~ "call bpf_ringbuf_reserve (#131)"
    assert full_disasm =~ "call bpf_ringbuf_submit (#132)"
    assert full_disasm =~ "Refract.Plugs.DropUDP"

    # Filtered single-program disassembly
    tcx_only = Refract.disasm(DiagGateway, program: "tcx_egress")
    assert tcx_only =~ "<tcx_egress>"
    refute tcx_only =~ "<xdp_ingress>"

    # Disassembly of low-level Pure.xdp_packet_counter ELF
    assert {:ok, elf, _us} = Pure.xdp_packet_counter(name: "cnt_test")
    cnt_text = Disasm.disasm(elf)
    assert cnt_text =~ "<cnt_test> (section xdp,"
    assert cnt_text =~ "lock *(u64 *)(r0 + 0) += r1"

    # Error handling on malformed bytecode
    assert {:error, {:unaligned_bytecode, 3}} = Disasm.decode(<<1, 2, 3>>)
    assert {:error, {:truncated_ld_imm64, 0}} = Disasm.decode(<<0x18, 0, 0, 0, 0, 0, 0, 0>>)
  end
end
