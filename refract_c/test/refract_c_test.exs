defmodule RefractCTest do
  use ExUnit.Case, async: true

  alias Refract.Compiler.C
  alias Refract.Server

  test "RefractC and Refract.Compiler.C export expected APIs" do
    for {mod, funs} <- [
          {RefractC,
           [
             {:compile, 1},
             {:compile, 2},
             {:compile_timed, 1},
             {:compile_timed, 2},
             {:ensure_vmlinux_h, 0},
             {:ensure_vmlinux_h, 1}
           ]},
          {C,
           [
             {:compile, 1},
             {:compile, 2},
             {:compile_timed, 1},
             {:compile_timed, 2},
             {:ensure_vmlinux_h, 0},
             {:ensure_vmlinux_h, 1}
           ]}
        ] do
      Code.ensure_loaded!(mod)

      for {fun, arity} <- funs do
        assert function_exported?(mod, fun, arity),
               "expected #{inspect(mod)}.#{fun}/#{arity} to be exported"
      end
    end
  end

  test "RefractC facade delegates to Refract.Compiler.C" do
    tmp_dir = Path.join(System.tmp_dir!(), "refractc_test_#{System.unique_integer([:positive])}")
    File.mkdir_p!(tmp_dir)
    on_exit(fn -> File.rm_rf(tmp_dir) end)

    File.write!(Path.join(tmp_dir, "vmlinux.h"), "typedef unsigned int __u32;\n")
    assert {:ok, ^tmp_dir} = RefractC.ensure_vmlinux_h(vmlinux_dir: tmp_dir, bpftool: nil)

    assert {:error, :clang_not_found} =
             RefractC.compile("int x(void) { return 0; }", clang: nil, vmlinux: false)

    assert {:error, :clang_not_found} =
             RefractC.compile_timed("int x(void) { return 0; }", clang: nil, vmlinux: false)
  end

  test "Refract core dynamically discovers and dispatches to Refract.Compiler.C" do
    tmp_dir =
      Path.join(System.tmp_dir!(), "refract_interop_#{System.unique_integer([:positive])}")

    File.mkdir_p!(tmp_dir)
    on_exit(fn -> File.rm_rf(tmp_dir) end)

    File.write!(Path.join(tmp_dir, "vmlinux.h"), "typedef unsigned int __u32;\n")
    src = "int x(void) { return 0; }"

    assert {:ok, ^tmp_dir} = Refract.ensure_vmlinux_h(vmlinux_dir: tmp_dir, bpftool: nil)
    assert {:error, :clang_not_found} = Refract.compile_c(src, clang: nil, vmlinux: false)
    assert {:error, :clang_not_found} = Refract.compile_c_timed(src, clang: nil, vmlinux: false)

    assert {:error, :clang_not_found} =
             Server.start(c: src, compile_opts: [clang: nil, vmlinux: false])

    assert {:error, :clang_not_found} =
             Server.start(c_source: src, compile_opts: [clang: nil, vmlinux: false])

    assert {:error, :clang_not_found} =
             Refract.attach({:c, src}, :none, compile_opts: [clang: nil, vmlinux: false])

    assert {:error, :clang_not_found} =
             Refract.attach({:c_source, src}, :none, compile_opts: [clang: nil, vmlinux: false])

    if System.find_executable("clang") do
      valid_src = """
      __attribute__((section("xdp"), used))
      int xdp_interop_pass(void *ctx) {
          (void)ctx;
          return 2;
      }
      char LICENSE[] __attribute__((section("license"), used)) = "GPL";
      """

      assert {:ok, elf} = Refract.compile_c(valid_src, vmlinux: false)

      assert <<0x7F, "ELF", 2, 1, 1, 0, _pad::64, 1::little-16, 247::little-16, _rest::binary>> =
               elf

      assert :binary.match(elf, "xdp_interop_pass\0") != :nomatch

      assert {:ok, elf2, elapsed_us} = RefractC.compile_timed(valid_src, vmlinux: false)
      assert elapsed_us >= 0
      assert <<0x7F, "ELF", _::binary>> = elf2
    end
  end
end
