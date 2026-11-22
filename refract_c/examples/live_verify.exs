# End-to-end live verification script for Refract (:refract + :refract_c) on Linux.
#
# Run from refract_c/ inside an isolated network namespace with a veth pair (never attach to a host NIC):
#   cd refract_c
#   sudo nsenter --net=/var/run/netns/refract_test \
#     mix run examples/live_verify.exs --ifname veth0 --peer-ip 192.0.2.2

alias Refract.Compiler
alias Refract.Link
alias Refract.Map, as: BpfMap
alias Refract.Packet
alias Refract.Probe
alias Refract.RingBuf
alias Refract.Server
alias Refract.Telemetry
alias Refract.Test, as: BpfTest

{opts, _, _} =
  OptionParser.parse(System.argv(),
    strict: [ifname: :string, peer_ip: :string, vmlinux_dir: :string]
  )

ifname = Keyword.get(opts, :ifname, "veth0")
peer_ip = Keyword.get(opts, :peer_ip, "192.0.2.2")
vmlinux_dir = Keyword.get(opts, :vmlinux_dir)
compile_opts = if vmlinux_dir, do: [vmlinux_dir: vmlinux_dir], else: []

defmodule LiveVerifyHelpers do
  def assert!(true, _msg), do: :ok
  def assert!(false, msg), do: raise("ASSERTION FAILED: #{msg}")

  def ping!(peer_ip, count) do
    {out, status} =
      System.cmd("ping", ["-c", Integer.to_string(count), "-i", "0.01", "-W", "2", peer_ip],
        stderr_to_stdout: true
      )

    if status != 0 do
      raise("ping failed (exit #{status}): #{out}")
    end

    :ok
  end

  def ping_on_cpu!(peer_ip, count, cpu) do
    case System.find_executable("taskset") do
      nil ->
        ping!(peer_ip, count)

      taskset ->
        {out, status} =
          System.cmd(
            taskset,
            [
              "-c",
              Integer.to_string(cpu),
              "ping",
              "-c",
              Integer.to_string(count),
              "-i",
              "0.01",
              "-W",
              "2",
              peer_ip
            ],
            stderr_to_stdout: true
          )

        if status != 0 do
          raise("taskset ping failed (exit #{status}): #{out}")
        end

        :ok
    end
  end

  def decode_stats(<<packets::little-64, bytes::little-64, version::little-32, tag::little-32>>) do
    %{packets: packets, bytes: bytes, version: version, tag: tag}
  end

  def decode_event(
        <<seq::little-64, ts_ns::little-64, pkt_len::little-32, version::little-32,
          tag::little-32, _pad::little-32>>
      ) do
    %{seq: seq, ts_ns: ts_ns, pkt_len: pkt_len, version: version, tag: tag}
  end

  def collect_events(tag, min_count, timeout_ms \\ 2_000) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_collect(tag, min_count, deadline, [])
  end

  defp do_collect(tag, min_count, deadline, acc) do
    if length(acc) >= min_count do
      drain_remaining(tag, acc)
    else
      rem_ms = max(deadline - System.monotonic_time(:millisecond), 0)

      receive do
        {^tag, batch} ->
          do_collect(tag, min_count, deadline, acc ++ batch)
      after
        rem_ms -> acc
      end
    end
  end

  defp drain_remaining(tag, acc) do
    receive do
      {^tag, batch} -> drain_remaining(tag, acc ++ batch)
    after
      50 -> acc
    end
  end

  def gc_and_settle do
    for p <- Process.list(), do: :erlang.garbage_collect(p)
    Process.sleep(150)
    for p <- Process.list(), do: :erlang.garbage_collect(p)
    Process.sleep(100)
  end

  def open_fd_count do
    "/proc/self/fd" |> File.ls!() |> length()
  end

  def xdp_c_source(version, tag_hex) do
    """
    #include "vmlinux.h"
    #include <bpf/bpf_helpers.h>

    struct pkt_stats {
        __u64 packets;
        __u64 bytes;
        __u32 version;
        __u32 tag;
    };

    struct pkt_event {
        __u64 seq;
        __u64 ts_ns;
        __u32 pkt_len;
        __u32 version;
        __u32 tag;
        __u32 pad;
    };

    struct {
        __uint(type, BPF_MAP_TYPE_ARRAY);
        __uint(max_entries, 4);
        __type(key, __u32);
        __type(value, struct pkt_stats);
    } stats_map SEC(".maps");

    struct {
        __uint(type, BPF_MAP_TYPE_RINGBUF);
        __uint(max_entries, 262144);
    } events_rb SEC(".maps");

    SEC("xdp")
    int xdp_monitor(struct xdp_md *ctx) {
        __u32 key0 = 0;
        __u32 key_ver = #{version};
        __u32 pkt_len = (__u32)((unsigned long)ctx->data_end - (unsigned long)ctx->data);

        struct pkt_stats *s0 = bpf_map_lookup_elem(&stats_map, &key0);
        __u64 seq = 0;
        if (s0) {
            seq = __sync_add_and_fetch(&s0->packets, 1);
            __sync_fetch_and_add(&s0->bytes, pkt_len);
            s0->version = #{version};
            s0->tag = #{tag_hex};
        }

        struct pkt_stats *sv = bpf_map_lookup_elem(&stats_map, &key_ver);
        if (sv) {
            __sync_fetch_and_add(&sv->packets, 1);
            __sync_fetch_and_add(&sv->bytes, pkt_len);
            sv->version = #{version};
            sv->tag = #{tag_hex};
        }

        struct pkt_event *ev = bpf_ringbuf_reserve(&events_rb, sizeof(*ev), 0);
        if (ev) {
            ev->seq = seq;
            ev->ts_ns = bpf_ktime_get_ns();
            ev->pkt_len = pkt_len;
            ev->version = #{version};
            ev->tag = #{tag_hex};
            ev->pad = 0;
            bpf_ringbuf_submit(ev, 0);
        }

        return XDP_PASS;
    }

    char LICENSE[] SEC("license") = "GPL";
    """
  end

  def invalid_xdp_c_source do
    """
    #include "vmlinux.h"
    #include <bpf/bpf_helpers.h>

    SEC("xdp")
    int xdp_invalid(struct xdp_md *ctx) {
        /* Deliberate unguarded packet dereference rejected by Linux BPF verifier */
        volatile __u8 *ptr = (__u8 *)(unsigned long)ctx->data;
        return ptr[1024] == 42 ? XDP_DROP : XDP_PASS;
    }

    char LICENSE[] SEC("license") = "GPL";
    """
  end

  def tcx_c_source do
    """
    #include "vmlinux.h"
    #include <bpf/bpf_helpers.h>

    SEC("tcx/ingress")
    int tcx_pass_ingress(struct __sk_buff *skb) {
        (void)skb;
        return 0;
    }

    char LICENSE[] SEC("license") = "GPL";
    """
  end

  def tracepoint_c_source do
    """
    #include "vmlinux.h"
    #include <bpf/bpf_helpers.h>

    struct {
        __uint(type, BPF_MAP_TYPE_ARRAY);
        __uint(max_entries, 1);
        __type(key, __u32);
        __type(value, __u64);
    } tp_cnt SEC(".maps");

    SEC("tracepoint/raw_syscalls/sys_enter")
    int tp_sys_enter(void *ctx) {
        (void)ctx;
        __u32 k = 0;
        __u64 *v = bpf_map_lookup_elem(&tp_cnt, &k);
        if (v) __sync_fetch_and_add(v, 1);
        return 0;
    }

    char LICENSE[] SEC("license") = "GPL";
    """
  end
end

alias LiveVerifyHelpers, as: H

IO.puts("=== Refract Live Verification (ifname=#{ifname}, peer_ip=#{peer_ip}) ===")

# Ensure vmlinux.h is dumped once and timed
t_vm0 = System.monotonic_time(:microsecond)
{:ok, vm_dir} = Compiler.C.ensure_vmlinux_h(compile_opts)
t_vm_ms = (System.monotonic_time(:microsecond) - t_vm0) / 1000.0
compile_opts = Keyword.put(compile_opts, :vmlinux_dir, vm_dir)
IO.puts("vmlinux.h ready in #{Float.round(t_vm_ms, 2)} ms (#{vm_dir})")

# ---------------------------------------------------------------------------
# PROOF 1: Live C CO-RE Compile -> bpf_object__open_mem -> XDP Attach on veth
# ---------------------------------------------------------------------------
IO.puts("\n--- PROOF 1: Live C CO-RE Compile -> open_mem -> XDP Attach ---")
v1_src = H.xdp_c_source(1, "0x11111111")
{:ok, v1_elf, v1_compile_us} = Refract.compile_c_timed(v1_src, compile_opts)

t_load0 = System.monotonic_time(:microsecond)

{:ok, srv} =
  Refract.attach(
    v1_elf,
    {:xdp, ifname},
    program: "xdp_monitor",
    ringbuf_map: "events_rb",
    on_event: {self(), :rb_events},
    enable_stats: true,
    compile_opts: compile_opts
  )

v1_load_attach_us = System.monotonic_time(:microsecond) - t_load0

H.ping!(peer_ip, 20)
v1_raw_events = H.collect_events(:rb_events, 20)
v1_events = Enum.map(v1_raw_events, &H.decode_event/1)

{:ok, s0_bin} = Server.map_lookup(srv, "stats_map", <<0::little-32>>)
v1_stats = H.decode_stats(s0_bin)
{:ok, status1} = Refract.status(srv)

IO.puts(
  "v1 compile=#{Float.round(v1_compile_us / 1000.0, 2)} ms (#{byte_size(v1_elf)} B ELF), " <>
    "load+attach=#{Float.round(v1_load_attach_us / 1000.0, 2)} ms"
)

IO.puts(
  "v1 stats: packets=#{v1_stats.packets} bytes=#{v1_stats.bytes} version=#{v1_stats.version} " <>
    "ringbuf_events=#{length(v1_events)} prog_id=#{status1.program.id} link_id=#{status1.link.id}"
)

H.assert!(v1_stats.packets >= 20, "expected >= 20 v1 packets, got #{v1_stats.packets}")
H.assert!(v1_stats.version == 1, "expected version 1")
H.assert!(length(v1_events) == v1_stats.packets, "ringbuf event count must equal packet counter")
H.assert!(Enum.all?(v1_events, &(&1.version == 1)), "all v1 ringbuf events must carry version=1")
IO.puts("PROOF 1: PASS")

# ---------------------------------------------------------------------------
# PROOF 2: Zero-Polling enif_select RingBuf Streaming
# ---------------------------------------------------------------------------
IO.puts("\n--- PROOF 2: Zero-Polling enif_select RingBuf Streaming ---")
wakeups_before_idle = status1.select_wakeups
Process.sleep(150)
{:ok, status_after_idle} = Refract.status(srv)
idle_delta = status_after_idle.select_wakeups - wakeups_before_idle

# Send a single UDP probe (triggers immediate peer ICMP unreachable reply with zero subprocess spawn)
{:ok, udp_sock} = :gen_udp.open(0, [:binary])
{:ok, peer_tuple} = :inet.parse_address(String.to_charlist(peer_ip))
t_pkt0 = System.monotonic_time(:microsecond)
:ok = :gen_udp.send(udp_sock, peer_tuple, 54_321, "refract_probe")

single_ev =
  receive do
    {:rb_events, batch} -> batch
  after
    2_000 -> []
  end

single_wake_us = System.monotonic_time(:microsecond) - t_pkt0
:gen_udp.close(udp_sock)
{:ok, status_single} = Refract.status(srv)

IO.puts(
  "select_wakeups=#{status_single.select_wakeups} idle_150ms_delta=#{idle_delta} " <>
    "last_wake_drain_us=#{status_single.last_wake_drain_us} udp_to_elixir_select_us=#{single_wake_us} " <>
    "events_received=#{status_single.events_received}"
)

H.assert!(status_single.ringbuf_active == true, "ringbuf must be active")
H.assert!(status_single.select_wakeups > 0, "expected >0 enif_select wakeups")
H.assert!(idle_delta == 0, "expected 0 wakeups during 150ms idle (zero polling!)")
H.assert!(length(single_ev) >= 1, "expected single packet event via enif_select")
IO.puts("PROOF 2: PASS")

# ---------------------------------------------------------------------------
# PROOF 3: State-Preserving Atomic Hot-Swap (bpf_map__reuse_fd + BPF_LINK_UPDATE)
# ---------------------------------------------------------------------------
IO.puts("\n--- PROOF 3: State-Preserving Atomic Hot-Swap ---")
{:ok, pre_swap_bin} = Server.map_lookup(srv, "stats_map", <<0::little-32>>)
pre_swap_stats = H.decode_stats(pre_swap_bin)
{:ok, pre_status} = Refract.status(srv)

v2_src = H.xdp_c_source(2, "0xCAFE2222")
{:ok, swap_meta} = Refract.hot_swap(srv, {:c_source, v2_src})

H.ping!(peer_ip, 20)
v2_raw_events = H.collect_events(:rb_events, 20)
v2_events = Enum.map(v2_raw_events, &H.decode_event/1)

{:ok, post_swap_bin} = Server.map_lookup(srv, "stats_map", <<0::little-32>>)
post_swap_stats = H.decode_stats(post_swap_bin)
{:ok, post_status} = Refract.status(srv)

IO.puts(
  "hot_swap: compile=#{Float.round(swap_meta.compile_us / 1000.0, 2)} ms, " <>
    "open+load+swap=#{Float.round(swap_meta.swap_us / 1000.0, 2)} ms, " <>
    "link_update=#{swap_meta.link_update_us} us, " <>
    "total=#{Float.round(swap_meta.total_us / 1000.0, 2)} ms, " <>
    "reused_maps=#{inspect(swap_meta.reused_maps)}"
)

IO.puts(
  "link_id: #{pre_status.link.id} -> #{post_status.link.id} (SAME), " <>
    "prog_id: #{swap_meta.old_prog_id} -> #{swap_meta.new_prog_id} (NEW), " <>
    "packets: #{pre_swap_stats.packets} -> #{post_swap_stats.packets} (CONTINUOUS), " <>
    "v2_events=#{length(v2_events)}"
)

H.assert!(post_status.link.id == pre_status.link.id, "link_id must stay identical on hot_swap")
H.assert!(swap_meta.new_prog_id != swap_meta.old_prog_id, "prog_id must change on hot_swap")
H.assert!("stats_map" in swap_meta.reused_maps, "stats_map must be reused")
H.assert!("events_rb" in swap_meta.reused_maps, "events_rb must be reused")

H.assert!(
  post_swap_stats.packets >= pre_swap_stats.packets + 20,
  "counter must continue monotonically across hot_swap"
)

H.assert!(post_swap_stats.version == 2, "stats version must be updated to 2")
H.assert!(post_swap_stats.tag == 0xCAFE2222, "stats tag must be updated to 0xCAFE2222")
H.assert!(Enum.all?(v2_events, &(&1.version == 2)), "all post-swap events must have version=2")

H.assert!(
  post_status.events_received == post_swap_stats.packets,
  "total drained ringbuf events (#{post_status.events_received}) must match continuous packet count (#{post_swap_stats.packets})"
)

# Verify transactional rollback when hot_swap target fails verifier
{:error, {rollback_errno, rollback_log}} =
  Refract.hot_swap(srv, {:c_source, H.invalid_xdp_c_source()})

{:ok, after_bad_swap} = Refract.status(srv)

H.assert!(
  rollback_errno == :eacces,
  "bad hot_swap should fail with :eacces, got #{inspect(rollback_errno)}"
)

H.assert!(byte_size(rollback_log) > 20, "verifier log must be non-empty")

H.assert!(
  after_bad_swap.program.id == swap_meta.new_prog_id,
  "failed hot_swap must keep active v2 prog"
)

IO.puts(
  "Transactional bad-program hot_swap rollback: PASS (errno=#{rollback_errno}, log=#{byte_size(rollback_log)} B)"
)

IO.puts("PROOF 3: PASS")

# ---------------------------------------------------------------------------
# PROOF 4: bpftool-Parity Live Telemetry + Batch Map Read + Verifier Error + TCX
# ---------------------------------------------------------------------------
IO.puts("\n--- PROOF 4: bpftool-Parity Telemetry + Batch Map + Verifier Capture + TCX ---")
{:ok, st4} = Refract.status(srv)
prog = st4.program
{:ok, prog_by_id} = Telemetry.prog_info_by_id(prog.id)
{:ok, all_prog_ids} = Refract.list_progs()
{:ok, all_link_ids} = Refract.list_links()
{:ok, all_map_ids} = Refract.list_maps()

IO.puts(
  "NIF prog_info: id=#{prog.id} name=#{prog.name} type=#{prog.type} tag=#{prog.tag} " <>
    "run_cnt=#{prog.run_cnt} run_time_ns=#{prog.run_time_ns} verified_insns=#{prog.verified_insns} " <>
    "xlated=#{prog.xlated_prog_len}B jited=#{prog.jited_prog_len}B btf_id=#{prog.btf_id} " <>
    "map_ids=#{inspect(prog.map_ids)}"
)

H.assert!(prog.run_cnt >= 20, "expected run_cnt >= 20, got #{prog.run_cnt}")
H.assert!(prog.run_time_ns > 0, "expected run_time_ns > 0")
H.assert!(prog.verified_insns > 0, "expected verified_insns > 0")
H.assert!(prog.xlated_prog_len > 0 and prog.jited_prog_len > 0, "expected non-zero xlated/jited")
H.assert!(byte_size(prog.tag) == 16, "expected 16-char hex tag")
H.assert!(length(prog.map_ids) >= 2, "expected >= 2 map_ids")
H.assert!(prog_by_id.id == prog.id and prog_by_id.tag == prog.tag, "prog_info_by_id parity")
H.assert!(prog.id in all_prog_ids, "prog_id in list_progs")
H.assert!(st4.link.id in all_link_ids, "link_id in list_links")
H.assert!(Enum.all?(prog.map_ids, &(&1 in all_map_ids)), "map_ids in list_maps")

# Cross-check exact id, tag, run_cnt against bpftool -j
{bpftool_json, 0} =
  System.cmd("bpftool", ["prog", "show", "id", Integer.to_string(prog.id), "-j"])

IO.puts("bpftool -j: #{String.trim(bpftool_json)}")
H.assert!(String.contains?(bpftool_json, "\"id\":#{prog.id}"), "bpftool id mismatch")
H.assert!(String.contains?(bpftool_json, "\"tag\":\"#{prog.tag}\""), "bpftool tag mismatch")

H.assert!(
  String.contains?(bpftool_json, "\"run_cnt\":#{prog.run_cnt}"),
  "bpftool run_cnt mismatch"
)

# Batch map lookup across stats_map (4 array slots, batch_size=2 to force multi-batch pagination)
{:ok, batch_entries} = Server.map_lookup_batch(srv, "stats_map", 2, 16)
{:ok, fresh_s0_bin} = Server.map_lookup(srv, "stats_map", <<0::little-32>>)
fresh_s0 = H.decode_stats(fresh_s0_bin)

decoded_batch =
  Enum.map(batch_entries, fn {<<k::little-32>>, v} -> {k, H.decode_stats(v)} end)

IO.puts("map_lookup_batch (batch_size=2): #{inspect(decoded_batch)}")
H.assert!(length(decoded_batch) == 4, "expected 4 array entries from map_lookup_batch")
{0, batch_s0} = Enum.find(decoded_batch, fn {k, _} -> k == 0 end)
H.assert!(batch_s0.packets == fresh_s0.packets, "batch entry 0 must match fresh map_lookup")

# Verifier error capture directly via Refract.open_mem + Refract.load
{:ok, bad_elf} = Refract.compile_c(H.invalid_xdp_c_source(), compile_opts)
{:ok, %{object: bad_obj}} = Refract.open_mem(bad_elf, %{object_name: "bad_xdp"})
{:error, {bad_errno, bad_log}} = Refract.load(bad_obj)
:ok = Refract.close(bad_obj)

first_err_line =
  bad_log
  |> String.split("\n")
  |> Enum.find(&String.contains?(&1, "invalid"))
  |> Kernel.||(String.slice(bad_log, 0, 140))

IO.puts(
  "Verifier rejection captured cleanly: errno=#{bad_errno}, excerpt=#{inspect(first_err_line)}"
)

H.assert!(bad_errno == :eacces, "expected :eacces on invalid BPF load, got #{inspect(bad_errno)}")
H.assert!(byte_size(bad_log) > 20, "expected kernel verifier diagnostic string")

# TCX ingress attach + link destroy check on isolated veth
{:ok, tcx_elf} = Refract.compile_c(H.tcx_c_source(), compile_opts)
{:ok, %{object: tcx_obj}} = Refract.open_mem(tcx_elf, %{object_name: "tcx_probe"})
:ok = Refract.load(tcx_obj)
{:ok, tcx_link} = Link.attach_tcx(tcx_obj, "tcx_pass_ingress", ifname, :ingress)
{:ok, tcx_linfo} = Link.info(tcx_link)
:ok = Link.destroy(tcx_link)
:ok = Refract.close(tcx_obj)
IO.puts("TCX ingress attach+destroy: link_id=#{tcx_linfo.id} type=#{tcx_linfo.type} -> PASS")
H.assert!(tcx_linfo.type == :tcx, "expected :tcx link type")
IO.puts("PROOF 4: PASS")

# Stop C XDP server before Proof 5 attaches Pure-Elixir XDP program to veth0
:ok = Refract.stop(srv)

# ---------------------------------------------------------------------------
# PROOF 5: Pure-Elixir Zero-clang Live Compile + Pure->Pure Atomic Hot-Swap
# ---------------------------------------------------------------------------
IO.puts("\n--- PROOF 5: Pure-Elixir Zero-clang Compile -> Linux Verifier + Pure->Pure Swap ---")

{:ok, pure_elf_v1, pure_compile_v1_us} =
  Compiler.Pure.xdp_packet_counter(name: "pure_xdp_cnt", map_name: "pkt_cnt", max_entries: 1)

t_pload0 = System.monotonic_time(:microsecond)

{:ok, pure_srv} =
  Refract.attach(
    pure_elf_v1,
    {:xdp, ifname},
    program: "pure_xdp_cnt",
    enable_stats: true
  )

pure_load_us = System.monotonic_time(:microsecond) - t_pload0

H.ping!(peer_ip, 5)
{:ok, <<pure_cnt_v1::little-64>>} = Server.map_lookup(pure_srv, "pkt_cnt", <<0::little-32>>)
{:ok, pure_st_v1} = Refract.status(pure_srv)

# Pure->Pure atomic hot-swap preserving pkt_cnt
{:ok, pure_elf_v2, pure_compile_v2_us} =
  Compiler.Pure.xdp_packet_counter(name: "pure_xdp_cnt_v2", map_name: "pkt_cnt", max_entries: 1)

{:ok, pure_swap_meta} = Refract.hot_swap(pure_srv, pure_elf_v2)

H.ping!(peer_ip, 5)
{:ok, <<pure_cnt_v2::little-64>>} = Server.map_lookup(pure_srv, "pkt_cnt", <<0::little-32>>)
{:ok, pure_st_v2} = Refract.status(pure_srv)

IO.puts(
  "Pure-Elixir (ZERO clang): v1_compile=#{Float.round(pure_compile_v1_us / 1000.0, 3)} ms " <>
    "(#{pure_compile_v1_us} us, #{byte_size(pure_elf_v1)} B ELF), " <>
    "v2_compile=#{pure_compile_v2_us} us, " <>
    "load+attach=#{Float.round(pure_load_us / 1000.0, 2)} ms"
)

IO.puts(
  "Pure-Elixir live kernel stats: v1_id=#{pure_st_v1.program.id} -> v2_id=#{pure_st_v2.program.id} " <>
    "(link_id=#{pure_st_v1.link.id} -> #{pure_st_v2.link.id}, swap=#{pure_swap_meta.swap_us} us, " <>
    "link_update=#{pure_swap_meta.link_update_us} us, reused=#{inspect(pure_swap_meta.reused_maps)}), " <>
    "verified_insns=#{pure_st_v2.program.verified_insns} xlated=#{pure_st_v2.program.xlated_prog_len}B " <>
    "jited=#{pure_st_v2.program.jited_prog_len}B btf_id=#{pure_st_v2.program.btf_id} " <>
    "pkt_cnt[0]: #{pure_cnt_v1} -> #{pure_cnt_v2}"
)

H.assert!(pure_compile_v1_us < 10_000, "pure Elixir compile must be < 10 ms")
H.assert!(pure_cnt_v1 >= 5, "expected pure-Elixir v1 pkt_cnt >= 5, got #{pure_cnt_v1}")

H.assert!(
  pure_cnt_v2 >= pure_cnt_v1 + 5,
  "expected continuous pkt_cnt across Pure->Pure hot_swap"
)

H.assert!(
  pure_st_v2.link.id == pure_st_v1.link.id,
  "link_id must stay identical on Pure->Pure swap"
)

H.assert!(
  pure_st_v2.program.id != pure_st_v1.program.id,
  "prog_id must change on Pure->Pure swap"
)

H.assert!("pkt_cnt" in pure_swap_meta.reused_maps, "pkt_cnt must be reused on Pure->Pure swap")
H.assert!(pure_st_v2.program.run_cnt >= 5, "expected pure-Elixir v2 run_cnt >= 5")
H.assert!(pure_st_v2.program.btf_id > 0, "expected valid kernel btf_id for pure-Elixir BTF")
:ok = Refract.stop(pure_srv)
IO.puts("PROOF 5: PASS")

# ---------------------------------------------------------------------------
# PROOF 6: Tracepoint bpf_link__destroy + OTP Process.exit(:kill) + FD Audit
# ---------------------------------------------------------------------------
IO.puts("\n--- PROOF 6: Tracepoint link_destroy + OTP :kill Crash Cleanup + FD Audit ---")

# 6A: Live tracepoint attach -> bpf_link__destroy (verifies no :eafnosupport)
{:ok, tp_elf} = Refract.compile_c(H.tracepoint_c_source(), compile_opts)
{:ok, %{object: tp_obj}} = Refract.open_mem(tp_elf, %{object_name: "tp_test"})
:ok = Refract.load(tp_obj)
{:ok, tp_stats_guard} = Refract.enable_stats()
{:ok, tp_link} = Link.attach_tracepoint(tp_obj, "tp_sys_enter", "raw_syscalls", "sys_enter")
{:ok, tp_linfo} = Link.info(tp_link)
_ = File.stat("/proc/self")
{:ok, <<tp_calls::little-64>>} = BpfMap.lookup(tp_obj, "tp_cnt", <<0::little-32>>)
{:ok, tp_pinfo} = Telemetry.prog_info(tp_obj, "tp_sys_enter")
destroy_res = Link.destroy(tp_link)
{:ok, links_after_tp_destroy} = Refract.list_links()
:ok = Refract.close(tp_obj)
:ok = Refract.disable_stats(tp_stats_guard)

IO.puts(
  "Tracepoint raw_syscalls/sys_enter: link_id=#{tp_linfo.id} type=#{tp_linfo.type} " <>
    "tp_cnt=#{tp_calls} run_cnt=#{tp_pinfo.run_cnt} link_destroy=#{inspect(destroy_res)}"
)

H.assert!(
  destroy_res == :ok,
  "tracepoint link_destroy must return :ok, got #{inspect(destroy_res)}"
)

H.assert!(tp_calls > 0, "expected tracepoint counter > 0")
H.assert!(tp_linfo.id not in links_after_tp_destroy, "destroyed tracepoint link must disappear")

# 6B: Start live Server with XDP + RingBuf + StatsGuard, then brutal Process.exit(:kill)
H.gc_and_settle()
fds_before_kills = H.open_fd_count()

for i <- 1..5 do
  {:ok, crash_srv} =
    Refract.start(
      elf: v1_elf,
      program: "xdp_monitor",
      attach: {:xdp, ifname},
      ringbuf_map: "events_rb",
      on_event: {self(), {:crash_rb, i}},
      enable_stats: true
    )

  H.ping!(peer_ip, 3)
  _ = H.collect_events({:crash_rb, i}, 3)
  {:ok, crash_st} = Refract.status(crash_srv)
  crash_link_id = crash_st.link.id
  crash_prog_id = crash_st.program.id

  mon_ref = Process.monitor(crash_srv)
  Process.exit(crash_srv, :kill)

  receive do
    {:DOWN, ^mon_ref, :process, ^crash_srv, :killed} -> :ok
  after
    2_000 -> raise("crash_srv #{i} did not exit on :kill")
  end

  H.gc_and_settle()

  {:ok, links_after_kill} = Refract.list_links()
  {:ok, progs_after_kill} = Refract.list_progs()

  H.assert!(crash_link_id not in links_after_kill, "killed server #{i} link_id leaked!")
  H.assert!(crash_prog_id not in progs_after_kill, "killed server #{i} prog_id leaked!")

  if i == 1 do
    IO.puts(
      "Post-:kill cleanup: killed link_id=#{crash_link_id} gone=true, " <>
        "prog_id=#{crash_prog_id} gone=true"
    )
  end
end

fds_after_kills = H.open_fd_count()
fd_delta = fds_after_kills - fds_before_kills

IO.puts(
  "5x brutal :kill FD audit: before=#{fds_before_kills}, after=#{fds_after_kills}, delta=#{fd_delta}"
)

H.assert!(fd_delta == 0, "expected 0 FD leak across 5x :kill, got delta=#{fd_delta}")
IO.puts("PROOF 6: PASS")

# ---------------------------------------------------------------------------
# PROOF 7: enable_stats: false Default + Dynamic Runtime Toggle
# ---------------------------------------------------------------------------
IO.puts("\n--- PROOF 7: enable_stats: false Default + Dynamic Runtime Toggle ---")

{:ok, stats_elf, _} =
  Compiler.Pure.xdp_packet_counter(name: "pure_stats_toggle", map_name: "pkt_cnt")

{:ok, stats_srv} = Refract.attach(stats_elf, {:xdp, ifname}, program: "pure_stats_toggle")

{:ok, st_init} = Refract.status(stats_srv)
H.ping!(peer_ip, 5)
{:ok, st_off} = Refract.status(stats_srv)
{:ok, <<cnt_off::little-64>>} = Server.map_lookup(stats_srv, "pkt_cnt", <<0::little-32>>)

:ok = Refract.enable_stats(stats_srv)
H.ping!(peer_ip, 5)
{:ok, st_on} = Refract.status(stats_srv)
{:ok, <<cnt_on::little-64>>} = Server.map_lookup(stats_srv, "pkt_cnt", <<0::little-32>>)

:ok = Refract.disable_stats(stats_srv)
run_cnt_at_disable = st_on.program.run_cnt
H.ping!(peer_ip, 5)
{:ok, st_off2} = Refract.status(stats_srv)
{:ok, <<cnt_off2::little-64>>} = Server.map_lookup(stats_srv, "pkt_cnt", <<0::little-32>>)
:ok = Refract.stop(stats_srv)

IO.puts(
  "stats default=#{st_init.stats_enabled} (run_cnt=#{st_off.program.run_cnt}, pkt_cnt=#{cnt_off}) -> " <>
    "enabled=#{st_on.stats_enabled} (run_cnt=#{st_on.program.run_cnt}, pkt_cnt=#{cnt_on}) -> " <>
    "disabled=#{st_off2.stats_enabled} (run_cnt=#{st_off2.program.run_cnt}, pkt_cnt=#{cnt_off2})"
)

H.assert!(st_init.stats_enabled == false, "enable_stats must default to false")
H.assert!(st_off.program.run_cnt == 0, "run_cnt must stay 0 while stats disabled")
H.assert!(cnt_off >= 5, "packets must still be counted while stats disabled")
H.assert!(st_on.stats_enabled == true, "enable_stats/1 must set stats_enabled=true")
H.assert!(st_on.program.run_cnt >= 5, "run_cnt must increment after enable_stats/1")
H.assert!(st_off2.stats_enabled == false, "disable_stats/1 must set stats_enabled=false")

H.assert!(
  st_off2.program.run_cnt == run_cnt_at_disable,
  "run_cnt must freeze after disable_stats/1"
)

H.assert!(cnt_off2 >= cnt_on + 5, "packets must continue incrementing after disable_stats/1")
IO.puts("PROOF 7: PASS")

# ---------------------------------------------------------------------------
# PROOF 8: Bounded Packed-Binary RingBuf Mode with Cooperative Yielding
# ---------------------------------------------------------------------------
IO.puts("\n--- PROOF 8: Bounded Packed-Binary RingBuf Mode ---")
parent = self()

{:ok, packed_srv} =
  Refract.attach(
    v1_elf,
    {:xdp, ifname},
    program: "xdp_monitor",
    ringbuf_map: "events_rb",
    ringbuf_mode: :packed,
    ringbuf_max_events: 4,
    on_event: fn count, packed_bin -> send(parent, {:packed_batch, count, packed_bin}) end
  )

H.ping!(peer_ip, 20)

packed_seqs =
  Stream.repeatedly(fn ->
    receive do
      {:packed_batch, count, bin} ->
        decoded = RingBuf.decode_packed(bin)
        H.assert!(length(decoded) == count, "packed count must match decoded length")

        {folded_cnt, seqs} =
          RingBuf.fold_packed(bin, {0, []}, fn sample, {c, acc} ->
            ev = H.decode_event(sample)
            {c + 1, [ev.seq | acc]}
          end)

        H.assert!(folded_cnt == count, "fold_packed count must match packed count")
        Enum.reverse(seqs)
    after
      250 -> :done
    end
  end)
  |> Enum.take_while(&(&1 != :done))
  |> List.flatten()

{:ok, packed_st} = Refract.status(packed_srv)
{:ok, packed_s0_bin} = Server.map_lookup(packed_srv, "stats_map", <<0::little-32>>)
packed_s0 = H.decode_stats(packed_s0_bin)
:ok = Refract.stop(packed_srv)

expected_seqs = Enum.to_list(1..packed_s0.packets)

IO.puts(
  "packed mode: packets=#{packed_s0.packets} decoded=#{length(packed_seqs)} " <>
    "select_wakeups=#{packed_st.select_wakeups} drain_yields=#{packed_st.drain_yields}"
)

H.assert!(packed_st.ringbuf_mode == :packed, "ringbuf_mode must be :packed")

H.assert!(
  packed_seqs == expected_seqs,
  "packed ringbuf sequences must be 1..N with zero gaps/dups"
)

IO.puts("PROOF 8: PASS")

# ---------------------------------------------------------------------------
# PROOF 9: Native PERCPU_ARRAY Support (Pure-Elixir Lock-Free Counter)
# ---------------------------------------------------------------------------
IO.puts("\n--- PROOF 9: Native PERCPU_ARRAY Multi-CPU Counter ---")
{:ok, ncpus} = BpfMap.num_possible_cpus()

{:ok, pcpu_elf, pcpu_compile_us} =
  Compiler.Pure.xdp_percpu_packet_counter(
    name: "pure_pcpu_xdp",
    map_name: "pcpu_cnt",
    max_entries: 2
  )

{:ok, pcpu_srv} = Refract.attach(pcpu_elf, {:xdp, ifname}, program: "pure_pcpu_xdp")

# Verify update_percpu (list and broadcast), lookup_percpu, and lookup_percpu_sum_u64
init_vals = for i <- 1..ncpus, do: <<i::little-64>>
:ok = Server.map_update_percpu(pcpu_srv, "pcpu_cnt", <<1::little-32>>, init_vals)
{:ok, read_back} = Server.map_lookup_percpu(pcpu_srv, "pcpu_cnt", <<1::little-32>>)
{:ok, read_sum} = Server.map_lookup_percpu_sum_u64(pcpu_srv, "pcpu_cnt", <<1::little-32>>)
expected_tri = div(ncpus * (ncpus + 1), 2)
H.assert!(read_back == init_vals, "lookup_percpu must return exact per-CPU binaries")
H.assert!(read_sum == expected_tri, "lookup_percpu_sum_u64 must equal exact sum #{expected_tri}")

# Broadcast zero across all CPUs on key 0, then drive traffic from distinct CPUs
:ok = Server.map_update_percpu(pcpu_srv, "pcpu_cnt", <<0::little-32>>, <<0::little-64>>)
cpu_a = min(4, ncpus - 1)
cpu_b = if ncpus > 5, do: 5, else: max(0, cpu_a - 1)
H.ping_on_cpu!(peer_ip, 10, cpu_a)
H.ping_on_cpu!(peer_ip, 10, cpu_b)

{:ok, per_cpu_bins} = Server.map_lookup_percpu(pcpu_srv, "pcpu_cnt", <<0::little-32>>)
{:ok, total_u64} = Server.map_lookup_percpu_sum_u64(pcpu_srv, "pcpu_cnt", <<0::little-32>>)
per_cpu_counts = Enum.map(per_cpu_bins, fn <<v::little-64>> -> v end)
:ok = Refract.stop(pcpu_srv)

IO.puts(
  "PERCPU_ARRAY (ncpus=#{ncpus}, compile=#{pcpu_compile_us} us): " <>
    "per_cpu=#{inspect(per_cpu_counts)} sum_u64=#{total_u64}"
)

H.assert!(length(per_cpu_counts) == ncpus, "lookup_percpu length must equal num_possible_cpus")
H.assert!(Enum.sum(per_cpu_counts) == total_u64, "lookup_percpu_sum_u64 must match Elixir sum")
H.assert!(total_u64 >= 20, "expected >= 20 total packets across CPUs, got #{total_u64}")
IO.puts("PROOF 9: PASS")

# ---------------------------------------------------------------------------
# PROOF 10: /sys/fs/bpf Pinning Zero-Drop :kill Crash Recovery + Takeover
# ---------------------------------------------------------------------------
IO.puts("\n--- PROOF 10: /sys/fs/bpf Pinning Zero-Drop :kill Crash Recovery ---")
pin_dir = "/sys/fs/bpf/refract_live_verify_pin"

{:ok, pin_v1_elf, _} =
  Compiler.Pure.xdp_packet_counter(name: "pure_pin_v1", map_name: "pkt_cnt", max_entries: 1)

{:ok, pin_v2_elf, _} =
  Compiler.Pure.xdp_packet_counter(name: "pure_pin_v2", map_name: "pkt_cnt", max_entries: 1)

{:ok, pin_srv1} =
  Refract.start(
    elf: pin_v1_elf,
    program: "pure_pin_v1",
    attach: {:xdp, ifname},
    pin_dir: pin_dir
  )

{:ok, pin_st1} = Refract.status(pin_srv1)
pinned_link_id = pin_st1.link.id
H.ping!(peer_ip, 10)
{:ok, <<cnt_before_kill::little-64>>} = Server.map_lookup(pin_srv1, "pkt_cnt", <<0::little-32>>)

# Verify direct pinned map handle lookup
{:ok, pmap_handle} = BpfMap.open_pinned(Path.join(pin_dir, "map_pkt_cnt"))
{:ok, <<pmap_cnt::little-64>>} = BpfMap.lookup(pmap_handle, <<0::little-32>>)
:ok = BpfMap.close(pmap_handle)
H.assert!(pmap_cnt == cnt_before_kill, "open_pinned map must match server map_lookup")

# Brutally kill Server 1 (terminate/2 does NOT run; link_dtor closes FD without unpinning)
pin_mon = Process.monitor(pin_srv1)
Process.exit(pin_srv1, :kill)

receive do
  {:DOWN, ^pin_mon, :process, ^pin_srv1, :killed} -> :ok
after
  2_000 -> raise("pin_srv1 did not exit on :kill")
end

H.gc_and_settle()
{:ok, links_while_dead} = Refract.list_links()
H.assert!(pinned_link_id in links_while_dead, "pinned link must remain LIVE after :kill")

# Send 10 MORE packets WHILE NO ELIXIR SERVER IS RUNNING!
H.ping!(peer_ip, 10)

# Start Server 2 adopting the pinned link + map seamlessly
{:ok, pin_srv2} =
  Refract.start_link(
    elf: pin_v1_elf,
    program: "pure_pin_v1",
    attach: {:xdp, ifname},
    pin_dir: pin_dir
  )

{:ok, pin_st2} = Refract.status(pin_srv2)
{:ok, <<cnt_after_adopt::little-64>>} = Server.map_lookup(pin_srv2, "pkt_cnt", <<0::little-32>>)

# Hot-swap adopted server to v2 and send 10 more packets
{:ok, pin_swap_meta} = Refract.hot_swap(pin_srv2, pin_v2_elf)
H.ping!(peer_ip, 10)
{:ok, <<cnt_after_swap::little-64>>} = Server.map_lookup(pin_srv2, "pkt_cnt", <<0::little-32>>)

:ok = Refract.unpin_and_stop(pin_srv2)
H.gc_and_settle()
{:ok, links_after_unpin} = Refract.list_links()

IO.puts(
  "Pinning crash recovery: link_id=#{pinned_link_id} -> #{pin_st2.link.id} (SAME, adopted=#{pin_st2.adopted}), " <>
    "pkt_cnt: before_kill=#{cnt_before_kill} -> after_adopt=#{cnt_after_adopt} (+#{cnt_after_adopt - cnt_before_kill} while dead) -> " <>
    "after_v2_swap=#{cnt_after_swap}, swap_link_id=#{pin_swap_meta.link_id}, " <>
    "unpinned_gone=#{pinned_link_id not in links_after_unpin}"
)

H.assert!(pin_st2.adopted == true, "Server 2 must adopt existing pinned link")
H.assert!(pin_st2.link.id == pinned_link_id, "adopted link_id must match pre-crash link_id")
H.assert!(cnt_after_adopt >= cnt_before_kill + 10, "zero packets lost while server was dead")

H.assert!(
  pin_swap_meta.link_id == pinned_link_id,
  "hot_swap on adopted server must preserve link_id"
)

H.assert!(
  cnt_after_swap >= cnt_after_adopt + 10,
  "counter must continue after hot_swap on adopted server"
)

H.assert!(pinned_link_id not in links_after_unpin, "unpin_and_stop must detach pinned link")
H.assert!(not File.exists?(pin_dir), "unpin_and_stop must remove empty pin_dir")
IO.puts("PROOF 10: PASS")

# ---------------------------------------------------------------------------
# PROOF 11: Kernel Capability Probing (Refract.Probe)
# ---------------------------------------------------------------------------
IO.puts("\n--- PROOF 11: Refract.Probe Kernel Capabilities ---")
{:ok, caps} = Refract.probe()

IO.puts(
  "probe: platform=#{caps.platform} kernel=#{caps.kernel_release} " <>
    "btf=#{caps.btf_available} jit=#{caps.jit_enabled} " <>
    "cap_bpf=#{caps.cap_bpf} cap_net_admin=#{caps.cap_net_admin} " <>
    "lpm_trie=#{caps.maps.lpm_trie} lru_hash=#{caps.maps.lru_hash} " <>
    "tcx=#{caps.links.tcx} link_update=#{caps.links.link_update}"
)

H.assert!(caps.platform == :linux and caps.supported == true, "must detect supported Linux host")
H.assert!(caps.btf_available == true, "BTF must be available")
H.assert!(caps.jit_enabled == true, "BPF JIT must be enabled")
H.assert!(caps.maps.lpm_trie == true, "LPM_TRIE map must be supported")
H.assert!(caps.maps.lru_hash == true, "LRU_HASH map must be supported")
H.assert!(caps.links.tcx == true, "TCX link must be supported")
H.assert!(caps.links.link_update == true, "BPF_LINK_UPDATE must be supported")
H.assert!(Probe.check_requirement(caps, :xdp) == :ok, "xdp requirement must pass")
H.assert!(Probe.check_requirement(caps, :tcx) == :ok, "tcx requirement must pass")
H.assert!(Probe.check_requirement(caps, :lpm_trie) == :ok, "lpm_trie requirement must pass")
IO.puts("PROOF 11: PASS")

# ---------------------------------------------------------------------------
# PROOF 12: AOT Multi-Hook `use Refract` Module (XDP + TCX Sharing Maps)
# ---------------------------------------------------------------------------
IO.puts("\n--- PROOF 12: Multi-Hook use Refract Module (XDP + TCX) ---")

defmodule LiveVerifyGateway do
  use Refract

  counter :blocked_cnt
  counter :total_cnt
  blocklist :bad_cidrs, type: :lpm_ipv4, max_entries: 128
  stream :alerts, ringbuf_kb: 64

  xdp :ingress do
    plug Refract.Plugs.DropInvalid
    drop ipv4(src_in: :bad_cidrs), count: :blocked_cnt
    drop udp(dport: 53), count: :blocked_cnt, emit: :alerts
    plug Refract.Plugs.CountPackets, map: :total_cnt
    plug Refract.Plugs.SampleRingBuf, stream: :alerts, every: 1
    pass tcp(dport: 443)
    default :pass
  end

  tcx :egress, direction: :egress do
    drop tcp(dport: 25)
    default :pass
  end
end

{:ok, gw_srv} =
  Refract.attach(
    LiveVerifyGateway,
    [ingress: {:xdp, ifname}, egress: {:tcx, ifname, :egress}],
    ringbuf_map: "alerts",
    on_event: {self(), :gw_alerts}
  )

:ok = Server.map_put_cidr(gw_srv, "bad_cidrs", "10.99.0.0/16", <<1::little-32>>)
H.ping!(peer_ip, 5)
gw_events = H.collect_events(:gw_alerts, 5)
{:ok, gw_st} = Refract.status(gw_srv)
{:ok, gw_total} = Server.map_lookup_percpu_sum_u64(gw_srv, "total_cnt", <<0::little-32>>)

IO.puts(
  "Multi-hook gateway: ingress_link=#{gw_st.hooks.ingress.link.id} " <>
    "egress_link=#{gw_st.hooks.egress.link.id} total_cnt=#{gw_total} " <>
    "alerts=#{length(gw_events)} ringbuf_drops=#{inspect(gw_st.ringbuf_drops)}"
)

H.assert!(gw_st.hooks.ingress.link.type == :xdp, "ingress hook must be XDP link")
H.assert!(gw_st.hooks.egress.link.type == :tcx, "egress hook must be TCX link")
H.assert!(gw_total >= 5, "expected >= 5 counted packets on multi-hook gateway")
H.assert!(length(gw_events) >= 5, "expected >= 5 ringbuf alert samples")
H.assert!(gw_st.ringbuf_drops["alerts"] == 0, "expected 0 alerts ringbuf drops")

# ---------------------------------------------------------------------------
# PROOF 16 (Part A): Live Zero-Downtime debug/2 -> Trace Events -> undebug/1
# ---------------------------------------------------------------------------
IO.puts("\n--- PROOF 16: Live Zero-Downtime Refract.debug/2 & undebug/1 ---")
pre_dbg_ingress_link = gw_st.hooks.ingress.link.id
pre_dbg_egress_link = gw_st.hooks.egress.link.id
{:ok, pre_dbg_cnt} = Server.map_lookup_percpu_sum_u64(gw_srv, "total_cnt", <<0::little-32>>)

dbg_parent = self()

{:ok, dbg_meta} =
  Refract.debug(gw_srv,
    sample: 1,
    on_event: fn ev -> send(dbg_parent, {:dbg_trace, ev}) end
  )

H.ping!(peer_ip, 5)

dbg_traces =
  Stream.repeatedly(fn ->
    receive do
      {:dbg_trace, ev} -> ev
    after
      300 -> :done
    end
  end)
  |> Enum.take_while(&(&1 != :done))

{:ok, dbg_st} = Refract.status(gw_srv)
{:ok, mid_dbg_cnt} = Server.map_lookup_percpu_sum_u64(gw_srv, "total_cnt", <<0::little-32>>)
{:ok, undbg_meta} = Refract.undebug(gw_srv)
H.ping!(peer_ip, 5)
{:ok, post_dbg_st} = Refract.status(gw_srv)
{:ok, post_dbg_cnt} = Server.map_lookup_percpu_sum_u64(gw_srv, "total_cnt", <<0::little-32>>)

IO.puts(
  "debug/undebug: debug_compile=#{dbg_meta.compile_us} us debug_swap=#{dbg_meta.link_update_us} us " <>
    "undebug_swap=#{undbg_meta.link_update_us} us traces=#{length(dbg_traces)} " <>
    "ingress_link=#{pre_dbg_ingress_link}->#{post_dbg_st.hooks.ingress.link.id} " <>
    "egress_link=#{pre_dbg_egress_link}->#{post_dbg_st.hooks.egress.link.id} " <>
    "total_cnt=#{pre_dbg_cnt}->#{mid_dbg_cnt}->#{post_dbg_cnt} " <>
    "drops=#{inspect(post_dbg_st.ringbuf_drops)}"
)

H.assert!(dbg_st.debug_active == true, "debug_active must be true during debug")
H.assert!(length(dbg_traces) >= 5, "must receive decoded per-plug debug traces")

H.assert!(
  Enum.any?(dbg_traces, &(is_atom(&1.plug) and is_binary(&1.src_ip))),
  "traces must decode plug and IPs"
)

H.assert!(post_dbg_st.debug_active == false, "debug_active must be false after undebug")

H.assert!(
  post_dbg_st.hooks.ingress.link.id == pre_dbg_ingress_link,
  "ingress link_id must remain identical"
)

H.assert!(
  post_dbg_st.hooks.egress.link.id == pre_dbg_egress_link,
  "egress link_id must remain identical"
)

H.assert!(mid_dbg_cnt >= pre_dbg_cnt + 5, "live counter must stay continuous across debug swap")

H.assert!(
  post_dbg_cnt >= mid_dbg_cnt + 5,
  "live counter must stay continuous across undebug swap"
)

H.assert!(post_dbg_st.ringbuf_drops["alerts"] == 0, "alerts ringbuf_drops must be 0")

# ---------------------------------------------------------------------------
# PROOF 17: prog_dump/2 + Refract.Disasm on Live Kernel Bytecode
# ---------------------------------------------------------------------------
IO.puts("\n--- PROOF 17: Refract.prog_dump/2 + Refract.Disasm ---")
{:ok, dump} = Refract.prog_dump(gw_srv, :ingress)
disasm_text = Refract.disasm(dump.xlated)
disasm_lines = String.split(disasm_text, "\n", trim: true)

IO.puts(
  "prog_dump: xlated=#{byte_size(dump.xlated)} B jited=#{byte_size(dump.jited)} B disasm_lines=#{length(disasm_lines)}"
)

H.assert!(byte_size(dump.xlated) > 0, "xlated bytecode must be non-empty")
H.assert!(byte_size(dump.jited) > 0, "jited native ARM64 code must be non-empty")
H.assert!(length(disasm_lines) > 0, "disasm must decode kernel xlated instructions")

:ok = Refract.stop(gw_srv)
IO.puts("PROOF 12 / 16 / 17: PASS")

# ---------------------------------------------------------------------------
# PROOF 13: Dual-Mode Refract.Test Sim vs Kernel BPF_PROG_TEST_RUN Parity
# ---------------------------------------------------------------------------
IO.puts("\n--- PROOF 13: Refract.Test Dual-Mode Sim vs Kernel Parity ---")
test_maps = %{bad_cidrs: ["10.99.0.0/16"]}

cases = [
  {"udp_53_drop", :ingress, Packet.udp(src: "10.98.1.2", dst: "198.51.100.1", dport: 53), :drop},
  {"tcp_443_pass", :ingress, Packet.tcp(src: "10.98.1.2", dst: "198.51.100.1", dport: 443),
   :pass},
  {"lpm_cidr_hit", :ingress, Packet.tcp(src: "10.99.1.2", dst: "198.51.100.1", dport: 443),
   :drop},
  {"lpm_cidr_miss", :ingress, Packet.tcp(src: "10.98.1.2", dst: "198.51.100.1", dport: 443),
   :pass},
  {"invalid_ipv4_short", :ingress, Packet.raw(size: 20, ethertype: 0x0800), :drop},
  {"invalid_ipv4_ihl", :ingress, Packet.ipv4(ihl: 3), :drop},
  {"tcx_smtp_drop", :egress, Packet.tcp(src: "10.98.1.2", dst: "198.51.100.1", dport: 25), :drop},
  {"tcx_https_pass", :egress, Packet.tcp(src: "10.98.1.2", dst: "198.51.100.1", dport: 443),
   :pass}
]

Enum.each(cases, fn {label, hook, pkt, expected} ->
  {:ok, res} =
    BpfTest.run(LiveVerifyGateway, hook, pkt, mode: :both, maps: test_maps, repeat: 100)

  IO.puts(
    "  #{label}: sim=#{res.sim.action} kernel=#{res.kernel.action} " <>
      "parity=#{res.parity} duration_ns=#{res.kernel.duration_ns}"
  )

  H.assert!(res.parity == true, "#{label}: sim and kernel must agree")
  H.assert!(res.action == expected, "#{label}: expected #{expected}, got #{res.action}")
end)

IO.puts("PROOF 13: PASS")

# ---------------------------------------------------------------------------
# PROOF 14: Live Refract.Migration Growing HASH Blocklist (64 -> 256)
# ---------------------------------------------------------------------------
IO.puts("\n--- PROOF 14: Live Refract.Migration (HASH max_entries 64 -> 256) ---")

defmodule LiveMigV1 do
  use Refract

  counter :mig_cnt
  blocklist :exact_ips, type: :hash, max_entries: 64

  xdp :ingress do
    drop ipv4(src_in: :exact_ips), count: :mig_cnt
    plug Refract.Plugs.CountPackets, map: :mig_cnt
    default :pass
  end
end

defmodule LiveMigV2 do
  use Refract

  counter :mig_cnt
  blocklist :exact_ips, type: :hash, max_entries: 256

  xdp :ingress do
    drop ipv4(src_in: :exact_ips), count: :mig_cnt
    plug Refract.Plugs.CountPackets, map: :mig_cnt
    default :pass
  end
end

{:ok, mig_srv} = Refract.attach(LiveMigV1, {:xdp, ifname})
{:ok, mig_st1} = Refract.status(mig_srv)
{:ok, ip1} = Packet.parse_ipv4("10.10.0.1")
{:ok, ip2} = Packet.parse_ipv4("10.10.0.2")
:ok = Server.map_update(mig_srv, "exact_ips", ip1, <<1::little-32>>)
:ok = Server.map_update(mig_srv, "exact_ips", ip2, <<2::little-32>>)
H.ping!(peer_ip, 5)
{:ok, mig_cnt1} = Server.map_lookup_percpu_sum_u64(mig_srv, "mig_cnt", <<0::little-32>>)

{:ok, mig_meta} =
  Refract.hot_swap(mig_srv, LiveMigV2, migrate: true, reconcile_mode: :overwrite_missing)

H.ping!(peer_ip, 5)
{:ok, mig_st2} = Refract.status(mig_srv)
{:ok, mig_cnt2} = Server.map_lookup_percpu_sum_u64(mig_srv, "mig_cnt", <<0::little-32>>)
{:ok, v_ip1} = Server.map_lookup(mig_srv, "exact_ips", ip1)
{:ok, v_ip2} = Server.map_lookup(mig_srv, "exact_ips", ip2)
:ok = Refract.stop(mig_srv)

IO.puts(
  "Migration 64->256: link_id=#{mig_st1.link.id}->#{mig_st2.link.id} " <>
    "max_entries=#{mig_st1.maps["exact_ips"].max_entries}->#{mig_st2.maps["exact_ips"].max_entries} " <>
    "reused=#{inspect(mig_meta.reused_maps)} migrated=#{inspect(mig_meta.migration.migrated)} " <>
    "mig_cnt=#{mig_cnt1}->#{mig_cnt2}"
)

H.assert!(mig_st2.link.id == mig_st1.link.id, "migration hot_swap must keep identical link_id")
H.assert!(mig_st2.maps["exact_ips"].max_entries == 256, "migrated map must have max_entries=256")
H.assert!("mig_cnt" in mig_meta.reused_maps, "unchanged mig_cnt must be reused via reuse_fd")

H.assert!(
  v_ip1 == <<1::little-32>> and v_ip2 == <<2::little-32>>,
  "migrated HASH entries must be preserved"
)

H.assert!(mig_cnt2 >= mig_cnt1 + 5, "reused counter must remain continuous across migration")
IO.puts("PROOF 14: PASS")

# ---------------------------------------------------------------------------
# PROOF 15: Safe XDP Exclusive Guard + TCX Chain Ordering
# ---------------------------------------------------------------------------
IO.puts("\n--- PROOF 15: Safe XDP Exclusive Guard + TCX Chain Ordering ---")
{:ok, xdp_elf1, _} = Compiler.Pure.xdp_return(name: "xdp_guard_1", action: 2)
{:ok, xdp_elf2, _} = Compiler.Pure.xdp_return(name: "xdp_guard_2", action: 2)
{:ok, %{object: xobj1}} = Refract.open_mem(xdp_elf1)
:ok = Refract.load(xobj1)
{:ok, xlink1} = Link.attach_xdp(xobj1, "xdp_guard_1", ifname, mode: :auto, exclusive: true)

{:ok, %{object: xobj2}} = Refract.open_mem(xdp_elf2)
:ok = Refract.load(xobj2)
busy_res = Link.attach_xdp(xobj2, "xdp_guard_2", ifname, mode: :auto, exclusive: true)
{:ok, xlink1_info} = Link.info(xlink1)

:ok = Refract.close(xobj2)
:ok = Link.destroy(xlink1)
:ok = Refract.close(xobj1)

H.assert!(
  match?({:error, {:xdp_busy, _}}, busy_res),
  "2nd exclusive XDP attach must return {:error, {:xdp_busy, _}}"
)

{:ok, tcx_elf_a} = Compiler.C.compile(H.tcx_c_source(), compile_opts)
{:ok, %{object: tobj1}} = Refract.open_mem(tcx_elf_a)
:ok = Refract.load(tobj1)
{:ok, tlink1} = Link.attach_tcx(tobj1, "tcx_pass_ingress", ifname, :ingress, position: :first)

{:ok, %{object: tobj2}} = Refract.open_mem(tcx_elf_a)
:ok = Refract.load(tobj2)

{:ok, tlink2} =
  Link.attach_tcx(tobj2, "tcx_pass_ingress", ifname, :ingress, position: {:after, tlink1})

{:ok, tl1_info} = Link.info(tlink1)
{:ok, tl2_info} = Link.info(tlink2)

:ok = Link.destroy(tlink2)
:ok = Link.destroy(tlink1)
:ok = Refract.close(tobj2)
:ok = Refract.close(tobj1)

IO.puts(
  "XDP guard=#{inspect(busy_res)} (link1_id=#{xlink1_info.id} preserved); " <>
    "TCX chain: first=#{tl1_info.id} after=#{tl2_info.id} (destroyed cleanly)"
)

H.assert!(tl1_info.type == :tcx and tl2_info.type == :tcx, "chained links must be :tcx")
H.assert!(tl1_info.id != tl2_info.id, "chained TCX links must have distinct IDs")
IO.puts("PROOF 15: PASS")

IO.puts("\n=== ALL 17 LIVE PROOFS PASSED ===")
