defmodule Refract.Compiler.CTest do
  use ExUnit.Case, async: true

  alias Refract.Compiler.C

  test "ensure_vmlinux_h reuses an existing non-empty cached vmlinux.h" do
    tmp_dir = Path.join(System.tmp_dir!(), "refract_ctest_#{System.unique_integer([:positive])}")
    File.mkdir_p!(tmp_dir)
    on_exit(fn -> File.rm_rf(tmp_dir) end)

    File.write!(Path.join(tmp_dir, "vmlinux.h"), "typedef unsigned int __u32;\n")
    assert {:ok, ^tmp_dir} = C.ensure_vmlinux_h(vmlinux_dir: tmp_dir, bpftool: nil)
  end

  test "ensure_vmlinux_h returns :bpftool_not_found when bpftool is unavailable" do
    tmp_dir = Path.join(System.tmp_dir!(), "refract_nobpf_#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm_rf(tmp_dir) end)

    assert {:error, :bpftool_not_found} = C.ensure_vmlinux_h(vmlinux_dir: tmp_dir, bpftool: nil)
  end

  test "compile returns :clang_not_found when clang is unavailable" do
    assert {:error, :clang_not_found} =
             C.compile("int x(void) { return 0; }", clang: nil, vmlinux: false)
  end

  test "compiles standalone C BPF program and captures diagnostics on syntax error" do
    case System.find_executable("clang") do
      nil ->
        assert {:error, :clang_not_found} = C.compile("int x(void) { return 0; }", vmlinux: false)

      _clang ->
        valid_src = """
        __attribute__((section("xdp"), used))
        int xdp_pass_only(void *ctx) {
            (void)ctx;
            return 2;
        }
        char LICENSE[] __attribute__((section("license"), used)) = "GPL";
        """

        assert {:ok, elf, elapsed_us} = C.compile_timed(valid_src, vmlinux: false)
        assert elapsed_us >= 0

        assert <<0x7F, "ELF", 2, 1, 1, 0, _::64, 1::little-16, 247::little-16, _::binary>> = elf

        assert :binary.match(elf, "xdp_pass_only\0") != :nomatch

        assert {:error, {:clang_failed, status, diag}} =
                 C.compile("int broken_syntax( {", vmlinux: false)

        assert status != 0
        assert is_binary(diag) and byte_size(diag) > 0

        vmlinux_dir =
          Path.join(System.tmp_dir!(), "refract_vml_#{System.unique_integer([:positive])}")

        File.mkdir_p!(vmlinux_dir)
        on_exit(fn -> File.rm_rf(vmlinux_dir) end)

        File.write!(
          Path.join(vmlinux_dir, "vmlinux.h"),
          "struct wrapper { struct forward_only; int x; };\n"
        )

        vmlinux_src = """
        #include "vmlinux.h"
        __attribute__((section("xdp"), used))
        int xdp_with_vmlinux(void *ctx) {
            (void)ctx;
            return 2;
        }
        char LICENSE[] __attribute__((section("license"), used)) = "GPL";
        """

        assert {:ok, elf_vmlinux} =
                 C.compile(vmlinux_src,
                   vmlinux: true,
                   vmlinux_dir: vmlinux_dir,
                   bpftool: nil,
                   cflags: ["-Werror"]
                 )

        assert <<0x7F, "ELF", 2, 1, 1, 0, _::64, 1::little-16, 247::little-16, _::binary>> =
                 elf_vmlinux
    end
  end
end
