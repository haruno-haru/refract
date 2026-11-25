defmodule RefractTest do
  use ExUnit.Case, async: true

  alias Refract.Compiler
  alias Refract.Link
  alias Refract.Map, as: BpfMap
  alias Refract.Probe
  alias Refract.RingBuf
  alias Refract.Server
  alias Refract.Telemetry
  alias Refract.TestRun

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
          {:compile_ir, 1},
          {:compile_ir, 2},
          {:compile_pipeline, 1},
          {:compile_pipeline, 2},
          {:inspect_ir, 1},
          {:disasm, 1},
          {:disasm, 2},
          {:format_verifier_error, 2},
          {:format_verifier_error, 3},
          {:simulate, 3},
          {:simulate, 4},
          {:start_link, 1},
          {:start, 1},
          {:attach, 1},
          {:attach, 2},
          {:attach, 3},
          {:detach, 1},
          {:detach, 2},
          {:hot_swap, 2},
          {:hot_swap, 3},
          {:status, 1},
          {:status, 2},
          {:stop, 1},
          {:stop, 2},
          {:unpin_and_stop, 1},
          {:unpin_and_stop, 2},
          {:open_mem, 1},
          {:open_mem, 2},
          {:load, 1},
          {:close, 1},
          {:list_progs, 0},
          {:list_links, 0},
          {:list_maps, 0},
          {:enable_stats, 0},
          {:enable_stats, 1},
          {:disable_stats, 1}
        ] do
      assert function_exported?(Refract, fun, arity),
             "expected Refract.#{fun}/#{arity} to be exported"
    end
  end

  test "submodule facades export clean APIs" do
    expected = [
      {BpfMap,
       [
         {:num_possible_cpus, 0},
         {:lookup, 2},
         {:lookup, 3},
         {:update, 3},
         {:update, 4},
         {:update, 5},
         {:delete, 2},
         {:delete, 3},
         {:lookup_percpu, 2},
         {:lookup_percpu, 3},
         {:lookup_percpu_sum_u64, 2},
         {:lookup_percpu_sum_u64, 3},
         {:update_percpu, 3},
         {:update_percpu, 4},
         {:update_percpu, 5},
         {:lookup_batch, 2},
         {:lookup_batch, 3},
         {:lookup_batch, 4},
         {:pin, 3},
         {:unpin, 3},
         {:open_pinned, 1},
         {:close, 1},
         {:reuse_fd, 3},
         {:fd, 1},
         {:fd, 2},
         {:info, 1},
         {:info, 2},
         {:lpm_ipv4_key, 1},
         {:lpm_ipv4_key, 2},
         {:parse_cidr, 1},
         {:decode_lpm_ipv4_key, 1},
         {:format_lpm_ipv4_key, 1},
         {:put_cidr, 4},
         {:put_cidr, 5},
         {:lookup_cidr, 3},
         {:delete_cidr, 3},
         {:dump, 1},
         {:dump, 2},
         {:dump, 3},
         {:count_entries, 1},
         {:count_entries, 2},
         {:fill_ratio, 1},
         {:fill_ratio, 2},
         {:compute_fill_ratio, 2}
       ]},
      {Link,
       [
         {:attach, 3},
         {:attach_xdp, 3},
         {:attach_xdp, 4},
         {:attach_xdp_with_runner, 3},
         {:attach_tcx, 4},
         {:attach_tcx, 5},
         {:normalize_tcx_opts, 1},
         {:attach_tracepoint, 4},
         {:attach_cgroup, 3},
         {:update_program, 3},
         {:destroy, 1},
         {:pin, 2},
         {:unpin, 1},
         {:unpin, 2},
         {:open_pinned, 1},
         {:pin_path, 1},
         {:info, 1},
         {:info_by_id, 1},
         {:if_nametoindex, 1}
       ]},
      {Probe,
       [
         {:capabilities, 0},
         {:parse_kernel_release, 1},
         {:parse_cap_eff, 1},
         {:check_requirement, 2},
         {:format_diagnostic, 2},
         {:version_at_least?, 2}
       ]},
      {TestRun,
       [
         {:run, 3},
         {:run, 4},
         {:decode_xdp_action, 1},
         {:decode_cgroup_skb_action, 1},
         {:clamp_data_out_size, 1},
         {:clamp_data_out_size, 2},
         {:normalize_opts, 1}
       ]},
      {Refract.Target,
       [
         {:resolve, 1},
         {:resolve, 2},
         {:parse_proc_cgroup, 1},
         {:join_cgroup_path, 1},
         {:join_cgroup_path, 2},
         {:target?, 1},
         {:target_list?, 1},
         {:named_hooks?, 1},
         {:extract_pids, 1}
       ]},
      {Refract.Supervisor,
       [
         {:start_link, 1},
         {:start_link, 2},
         {:stop, 1},
         {:stop, 2},
         {:stop, 3},
         {:normalize_child, 1},
         {:supervisor_process?, 1}
       ]},
      {RingBuf,
       [
         {:open, 1},
         {:open, 2},
         {:map_fd, 1},
         {:select, 2},
         {:consume, 1},
         {:consume, 2},
         {:consume_packed, 1},
         {:consume_packed, 2},
         {:decode_packed, 1},
         {:fold_packed, 3},
         {:close, 1}
       ]},
      {Telemetry,
       [
         {:enable_runtime_stats, 0},
         {:disable_runtime_stats, 1},
         {:prog_info, 2},
         {:prog_info_by_id, 1},
         {:prog_dump, 2},
         {:prog_dump_by_id, 1},
         {:prog_test_run, 3},
         {:prog_test_run, 4},
         {:link_info, 1},
         {:link_info_by_id, 1},
         {:list_prog_ids, 0},
         {:list_link_ids, 0},
         {:list_map_ids, 0}
       ]},
      {Server,
       [
         {:start_link, 1},
         {:start, 1},
         {:status, 1},
         {:hot_swap, 2},
         {:hot_swap, 3},
         {:set_stats, 2},
         {:map_lookup, 3},
         {:map_update, 4},
         {:map_delete, 3},
         {:map_lookup_percpu, 3},
         {:map_lookup_percpu_sum_u64, 3},
         {:map_update_percpu, 4},
         {:map_update_percpu, 5},
         {:map_lookup_batch, 2},
         {:stop, 1},
         {:unpin_and_stop, 1},
         {:unpin_and_stop, 2}
       ]},
      {Compiler.Pure,
       [
         {:compile, 1},
         {:compile_timed, 1},
         {:compile_ir, 1},
         {:compile_ir, 2},
         {:compile_ir!, 1},
         {:compile_ir!, 2},
         {:xdp_packet_counter, 0},
         {:xdp_packet_counter, 1},
         {:xdp_percpu_packet_counter, 0},
         {:xdp_percpu_packet_counter, 1},
         {:xdp_return, 0},
         {:xdp_return, 1}
       ]}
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

  test "Refract.Server rejects missing program source and invalid ringbuf/pin opts" do
    assert {:error, :missing_program_source} = Server.start([])
    assert {:error, {:invalid_ringbuf_mode, :bogus}} = Server.start(ringbuf_mode: :bogus)
    assert {:error, {:invalid_ringbuf_max_events, 0}} = Server.start(ringbuf_max_events: 0)
    assert {:error, {:invalid_ringbuf_max_bytes, 0}} = Server.start(ringbuf_max_bytes: 0)
    assert {:error, {:invalid_pin_dir, ""}} = Server.start(pin_dir: "")
  end

  test "C compiler entrypoints return actionable missing_optional_package error without :refract_c" do
    c_mod = Module.concat([Refract, "Compiler", "C"])
    assert c_mod == :"Elixir.Refract.Compiler.C"
    refute Code.ensure_loaded?(c_mod)

    expected =
      {:error,
       {:missing_optional_package, :refract_c,
        "add {:refract_c, ...} to your deps to compile C eBPF sources"}}

    src = "int xdp_noop(void *ctx) { (void)ctx; return 2; }"

    assert ^expected = Refract.compile_c(src)
    assert ^expected = Refract.compile_c(src, vmlinux: false)
    assert ^expected = Refract.compile_c_timed(src)
    assert ^expected = Refract.compile_c_timed(src, vmlinux: false)
    assert ^expected = Refract.ensure_vmlinux_h()
    assert ^expected = Refract.ensure_vmlinux_h([])
    assert ^expected = Server.start(c: src)
    assert ^expected = Server.start(c_source: src)
    assert ^expected = Refract.attach({:c, src}, :none)
    assert ^expected = Refract.attach({:c_source, src}, :none)
  end

  if :os.type() == {:unix, :linux} do
    test "Linux NIF resolves CPU count, lo ifindex, and opens array and percpu pure-Elixir ELFs" do
      assert {:ok, ncpus} = BpfMap.num_possible_cpus()
      assert is_integer(ncpus) and ncpus >= 1

      assert {:ok, idx} = Link.if_nametoindex("lo")
      assert is_integer(idx) and idx > 0
      assert {:error, _} = Link.if_nametoindex("refract_no_if0")

      assert {:ok, elf, _us} =
               Compiler.Pure.xdp_packet_counter(name: "pure_open_mem", map_name: "pkt_cnt")

      assert {:ok, %{object: obj, programs: ["pure_open_mem"], maps: ["pkt_cnt"]}} =
               Refract.open_mem(elf, %{object_name: "pure_unit"})

      assert :ok = Refract.close(obj)

      assert {:ok, pcpu_elf, _us} =
               Compiler.Pure.xdp_percpu_packet_counter(
                 name: "pure_pcpu_open",
                 map_name: "pcpu_cnt"
               )

      assert {:ok, %{object: pcpu_obj, programs: ["pure_pcpu_open"], maps: ["pcpu_cnt"]}} =
               Refract.open_mem(pcpu_elf, %{object_name: "pure_pcpu_unit"})

      assert :ok = Refract.close(pcpu_obj)

      assert {:error, link_reason} = Link.open_pinned("/sys/fs/bpf/refract_nonexistent_link")
      assert link_reason in [:enoent, :eacces, :eperm]

      assert {:error, map_reason} = BpfMap.open_pinned("/sys/fs/bpf/refract_nonexistent_map")
      assert map_reason in [:enoent, :eacces, :eperm]
    end
  end
end
