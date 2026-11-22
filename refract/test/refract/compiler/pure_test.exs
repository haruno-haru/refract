defmodule Refract.Compiler.PureTest do
  use ExUnit.Case, async: true

  alias Refract.Compiler.Pure

  test "emits valid ELF64 EM_BPF object for minimal XDP pass program" do
    assert {:ok, elf, elapsed_us} = Pure.xdp_return(name: "test_xdp_pass", action: 2)
    assert is_binary(elf)
    assert elapsed_us >= 0

    # ELF64 header magic, class=64-bit, data=little-endian, type=ET_REL(1), machine=EM_BPF(247)
    assert <<0x7F, "ELF", 2, 1, 1, 0, _pad::64, 1::little-16, 247::little-16, _rest::binary>> =
             elf

    assert :binary.match(elf, "license\0") != :nomatch
    assert :binary.match(elf, ".license\0") == :nomatch
    assert :binary.match(elf, "GPL\0") != :nomatch
    assert :binary.match(elf, ".BTF\0") != :nomatch
    assert :binary.match(elf, ".BTF.ext\0") != :nomatch
    assert :binary.match(elf, "test_xdp_pass\0") != :nomatch
  end

  test "emits BTF-defined .maps and R_BPF_64_64 relocation for XDP packet counter" do
    assert {:ok, elf, _elapsed_us} =
             Pure.xdp_packet_counter(name: "pure_counter", map_name: "pkt_cnt", max_entries: 4)

    assert <<0x7F, "ELF", 2, 1, 1, 0, _pad::64, 1::little-16, 247::little-16, _rest::binary>> =
             elf

    assert :binary.match(elf, ".maps\0") != :nomatch
    assert :binary.match(elf, ".relxdp\0") != :nomatch
    assert :binary.match(elf, "pkt_cnt\0") != :nomatch
    assert :binary.match(elf, "pure_counter\0") != :nomatch
  end

  test "emits lock-free PERCPU_ARRAY XDP counter without BPF_ATOMIC" do
    assert {:ok, elf, _elapsed_us} =
             Pure.xdp_percpu_packet_counter(
               name: "pure_pcpu_cnt",
               map_name: "pcpu_cnt",
               max_entries: 2
             )

    assert <<0x7F, "ELF", 2, 1, 1, 0, _pad::64, 1::little-16, 247::little-16, _rest::binary>> =
             elf

    assert :binary.match(elf, ".maps\0") != :nomatch
    assert :binary.match(elf, ".relxdp\0") != :nomatch
    assert :binary.match(elf, "pcpu_cnt\0") != :nomatch
    assert :binary.match(elf, "pure_pcpu_cnt\0") != :nomatch

    # Lock-free sequence: ldx_mem dw r1, [r0+0] (0x79, 0x01), add64 r1, 1 (0x07, 0x01, 1), stx_mem dw [r0+0], r1 (0x7B, 0x10)
    expected_inc =
      <<0x79, 0x01, 0::little-16, 0::little-32, 0x07, 0x01, 0::little-16, 1::little-32, 0x7B,
        0x10, 0::little-16, 0::little-32>>

    assert :binary.match(elf, expected_inc) != :nomatch
    # Must not emit BPF_ATOMIC 64-bit add (opcode 0xDB, dst=r0, src=r1 -> 0x10)
    assert :binary.match(elf, <<0xDB, 0x10, 0::little-16, 0::little-32>>) == :nomatch
  end

  test "emits BTF ringbuf map definition without key or value fields" do
    assert {:ok, elf} =
             Pure.compile(%{
               section: "xdp",
               name: "rb_prog",
               license: "GPL",
               maps: [
                 %{name: "events_rb", type: :ringbuf, max_entries: 4096}
               ],
               instructions: [
                 {:ld_map_fd, :r1, "events_rb"},
                 {:mov32, :r0, 2},
                 :exit
               ]
             })

    assert :binary.match(elf, ".maps\0") != :nomatch
    assert :binary.match(elf, "events_rb\0") != :nomatch
    assert :binary.match(elf, "type\0") != :nomatch
    assert :binary.match(elf, "max_entries\0") != :nomatch
    assert :binary.match(elf, "key\0") == :nomatch
    assert :binary.match(elf, "value\0") == :nomatch
  end

  test "encodes eBPF register nibbles in little-endian dst-low / src-high order" do
    assert {:ok, elf} =
             Pure.compile(%{
               section: "xdp",
               name: "reg_order",
               license: "GPL",
               maps: [],
               instructions: [
                 {:mov64, :r2, :r10},
                 {:mov32, :r0, 2},
                 :exit
               ]
             })

    # mov64 r2, r10 -> opcode=0xBF, regs=(10<<4)|2 = 0xA2
    assert :binary.match(elf, <<0xBF, 0xA2, 0::little-16, 0::little-32>>) != :nomatch
    # mov32 r0, 2 -> opcode=0xB4, regs=0x00, imm=2
    assert :binary.match(elf, <<0xB4, 0x00, 0::little-16, 2::little-32>>) != :nomatch
    # exit -> opcode=0x95
    assert :binary.match(elf, <<0x95, 0x00, 0::little-16, 0::little-32>>) != :nomatch
  end

  test "rejects unknown labels, maps, helpers, and unsupported instructions" do
    assert {:error, {:unknown_label, :missing}} =
             Pure.compile(%{
               instructions: [
                 {:jeq64, :r0, 0, :missing},
                 :exit
               ]
             })

    assert {:error, {:unknown_map, "nope"}} =
             Pure.compile(%{
               maps: [],
               instructions: [
                 {:ld_map_fd, :r1, "nope"},
                 :exit
               ]
             })

    assert {:error, {:unknown_helper, :not_a_helper}} =
             Pure.compile(%{
               instructions: [
                 {:call, :not_a_helper},
                 :exit
               ]
             })

    assert {:error, {:unsupported_instruction, {:bogus_op, :r0}}} =
             Pure.compile(%{
               instructions: [
                 {:bogus_op, :r0},
                 :exit
               ]
             })
  end
end
