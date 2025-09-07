defmodule RefractTest do
  use ExUnit.Case, async: true

  alias Refract.Compiler
  alias Refract.Link
  alias Refract.Map, as: BpfMap
  alias Refract.RingBuf
  alias Refract.Server
  alias Refract.Telemetry

  test "top-level Refract facade exports expected public API" do
    Code.ensure_loaded!(Refract)

    for {fun, arity} <- [
          {:compile_c, 1},
          {:compile_c, 2},
          {:compile_c_timed, 1},
          {:compile_c_timed, 2},
          {:ensure_vmlinux_h, 0},
          {:ensure_vmlinux_h, 1},
          {:compile_pure, 1},
          {:compile_pure_timed, 1},
          {:start_link, 1},
          {:start, 1},
          {:attach, 2},
          {:attach, 3},
          {:hot_swap, 2},
          {:hot_swap, 3},
          {:status, 1},
          {:status, 2},
          {:stop, 1},
          {:open_mem, 1},
          {:open_mem, 2},
          {:load, 1},
          {:close, 1},
          {:list_progs, 0},
          {:list_links, 0},
          {:list_maps, 0},
          {:enable_stats, 0},
          {:disable_stats, 1}
        ] do
      assert function_exported?(Refract, fun, arity),
             "expected Refract.#{fun}/#{arity} to be exported"
    end
  end

  test "submodule facades export clean APIs" do
    expected = [
      {BpfMap, [{:lookup, 3}, {:update, 4}, {:update, 5}, {:delete, 3}, {:lookup_batch, 2}, {:lookup_batch, 3}, {:lookup_batch, 4}, {:reuse_fd, 3}, {:fd, 2}, {:info, 2}]},
      {Link, [{:attach, 3}, {:attach_xdp, 3}, {:attach_tcx, 4}, {:attach_tracepoint, 4}, {:update_program, 3}, {:destroy, 1}, {:info, 1}, {:info_by_id, 1}, {:if_nametoindex, 1}]},
      {RingBuf, [{:open, 2}, {:map_fd, 1}, {:select, 2}, {:consume, 1}, {:close, 1}]},
      {Telemetry, [{:enable_runtime_stats, 0}, {:disable_runtime_stats, 1}, {:prog_info, 2}, {:prog_info_by_id, 1}, {:link_info, 1}, {:link_info_by_id, 1}, {:list_prog_ids, 0}, {:list_link_ids, 0}, {:list_map_ids, 0}]},
      {Server, [{:start_link, 1}, {:start, 1}, {:status, 1}, {:hot_swap, 2}, {:hot_swap, 3}, {:map_lookup, 3}, {:map_update, 4}, {:map_delete, 3}, {:map_lookup_batch, 2}, {:stop, 1}]},
      {Compiler.C, [{:ensure_vmlinux_h, 0}, {:ensure_vmlinux_h, 1}, {:compile, 1}, {:compile, 2}, {:compile_timed, 1}, {:compile_timed, 2}]},
      {Compiler.Pure, [{:compile, 1}, {:compile_timed, 1}, {:xdp_packet_counter, 0}, {:xdp_packet_counter, 1}, {:xdp_return, 0}, {:xdp_return, 1}]}
    ]

    for {mod, funs} <- expected do
      Code.ensure_loaded!(mod)

      for {fun, arity} <- funs do
        assert function_exported?(mod, fun, arity),
               "expected #{inspect(mod)}.#{fun}/#{arity} to be exported"
      end
    end
  end

  test "Refract.compile_pure delegates to Refract.Compiler.Pure" do
    spec = %{
      section: "xdp",
      name: "facade_xdp_pass",
      license: "GPL",
      maps: [],
      instructions: [{:mov32, :r0, 2}, :exit]
    }

    assert {:ok, elf} = Refract.compile_pure(spec)
    assert <<0x7F, "ELF", _rest::binary>> = elf
    assert :binary.match(elf, "facade_xdp_pass\0") != :nomatch
  end

  test "Refract.Server rejects missing program source" do
    assert {:error, :missing_program_source} = Server.start([])
  end

  if :os.type() == {:unix, :linux} do
    test "Linux NIF opens pure-Elixir ELF in memory and resolves lo ifindex" do
      assert {:ok, idx} = Link.if_nametoindex("lo")
      assert is_integer(idx) and idx > 0
      assert {:error, _} = Link.if_nametoindex("refract_no_if0")

      assert {:ok, elf, _us} =
               Compiler.Pure.xdp_packet_counter(name: "pure_open_mem", map_name: "pkt_cnt")

      assert {:ok, %{object: obj, programs: ["pure_open_mem"], maps: ["pkt_cnt"]}} =
               Refract.open_mem(elf, %{object_name: "pure_unit"})

      assert :ok = Refract.close(obj)
    end
  end
end
