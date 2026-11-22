defmodule Refract.CgroupScopeAndOtpTest do
  use ExUnit.Case, async: true

  alias Refract.Disasm
  alias Refract.IR
  alias Refract.IR.Op
  alias Refract.IR.Program
  alias Refract.Packet
  alias Refract.Sim
  alias Refract.Supervisor, as: BpfSupervisor
  alias Refract.Test, as: BpfTest
  alias Refract.TestRun

  defmodule AppEgressPolicy do
    use Refract

    counter(:blocked)
    counter(:inspected)
    blocklist(:bad_cidrs, type: :lpm_ipv4, max_entries: 1024)
    stream(:alerts, ringbuf_kb: 64)

    cgroup :egress, direction: :egress do
      plug(Refract.Plugs.DropInvalid)
      plug(Refract.Plugs.CountPackets, map: :inspected)

      scope ports: [80, 443] do
        drop(ipv4(dst_in: :bad_cidrs), count: :blocked, emit: :alerts)
      end

      default(:pass)
    end
  end

  defmodule ScopeVariantsPolicy do
    use Refract

    counter(:tcp_hits)
    counter(:udp_hits)
    counter(:either_hits)
    blocklist(:deny_ips, type: :lru_hash, max_entries: 256)

    xdp :ingress do
      scope ports: 8080, proto: :tcp, match: :dport do
        drop(ipv4(src_in: :deny_ips), count: :tcp_hits)
      end

      scope ports: [53, 5353], proto: :udp, match: :sport do
        drop(ipv4(src_in: :deny_ips), count: :udp_hits)
      end

      scope ports: [9000], proto: :any, match: :either do
        drop(ipv4(src_in: :deny_ips), count: :either_hits)
      end

      default(:pass)
    end
  end

  defmodule PidFilteredAudit do
    use Refract

    counter(:syscalls)

    trace :sys_enter, "raw_syscalls/sys_enter", filter_pids: true do
      plug(Refract.Plugs.CountTracepoint, map: :syscalls)
    end
  end

  defmodule StaticPidAudit do
    use Refract

    counter(:syscalls)

    trace :sys_enter, "raw_syscalls/sys_enter", pids: [4242] do
      plug(Refract.Plugs.CountTracepoint, map: :syscalls)
    end
  end

  defmodule DummyWorker do
    use GenServer

    def child_spec(opts) do
      id = Keyword.fetch!(opts, :id)
      %{id: id, start: {__MODULE__, :start_link, [opts]}, type: :worker}
    end

    def start_link(opts) do
      GenServer.start_link(__MODULE__, opts)
    end

    @impl true
    def init(opts) do
      Process.flag(:trap_exit, true)
      {:ok, %{notify: Keyword.get(opts, :notify), tag: Keyword.get(opts, :tag)}}
    end

    @impl true
    def terminate(_reason, %{notify: pid, tag: tag}) when is_pid(pid) do
      send(pid, {:stopped, tag})
      :ok
    end

    def terminate(_reason, _state), do: :ok
  end

  describe "cgroup_skb AOT ELF compilation and L3 ABI" do
    test "compiles cgroup :egress into cgroup_skb/egress ELF with L3 offsets and 0/1 verdicts" do
      elf = AppEgressPolicy.__refract__(:elf)
      ir = AppEgressPolicy.__refract__(:ir)

      assert {:ok, [prog]} = Disasm.extract_elf_programs(elf)
      assert prog.section == "cgroup_skb/egress"
      assert prog.name == "cgroup_egress"

      # Uses __sk_buff.data (+76) and data_end (+80), and returns 0 (DROP) / 1 (PASS)
      assert :binary.match(prog.code, <<0x61, 0x67, 76::little-16, 0::little-32>>) != :nomatch
      assert :binary.match(prog.code, <<0x61, 0x68, 80::little-16, 0::little-32>>) != :nomatch

      assert :binary.match(prog.code, <<0xB4, 0x00, 0::little-16, 0::little-32, 0x95, 0::56>>) !=
               :nomatch

      assert :binary.match(prog.code, <<0xB4, 0x00, 0::little-16, 1::little-32, 0x95, 0::56>>) !=
               :nomatch

      # Header analysis omits :eth on cgroup_skb (L3-only)
      hdrs = IR.analyze_headers(hd(ir.programs))
      refute :eth in hdrs.headers
      assert :ipv4 in hdrs.headers
      assert hdrs.max_level == :l4

      # Disassembly is clean and readable
      dis = Refract.disasm(AppEgressPolicy)
      assert dis =~ "<cgroup_egress> (section cgroup_skb/egress"
      assert dis =~ "scope proto=any dport=[80, 443]"
    end

    test "decodes cgroup_skb return values in TestRun and Refract.Test" do
      assert TestRun.decode_cgroup_skb_action(1) == :pass
      assert TestRun.decode_cgroup_skb_action(0) == :drop
      assert TestRun.decode_cgroup_skb_action(3) == {:raw, 3}

      assert BpfTest.decode_hook_action({:cgroup_skb, :egress}, 1) == :pass
      assert BpfTest.decode_hook_action({:cgroup_skb, :ingress}, 0) == :drop
      assert BpfTest.decode_hook_action({:cgroup_skb, :egress}, 2) == {:raw, 2}
    end
  end

  describe "scope ports: and cgroup L3 dst_in: simulation" do
    test "applies scoped dst_in: blocklist only to scoped ports while leaving other ports untouched" do
      state = %{maps: %{bad_cidrs: ["198.51.100.0/24"]}}

      # Matching TCP/443 and UDP/80 -> blocked and counted
      https_bad = Packet.tcp(src: "10.0.0.2", dst: "198.51.100.42", dport: 443)
      res_https = Sim.run(AppEgressPolicy, :egress, https_bad, state)
      assert res_https.action == :drop
      assert res_https.maps.blocked[0] == 1
      assert res_https.maps.inspected[0] == 1
      assert length(res_https.events.alerts) == 1
      assert {Refract.DSL.Scope, :enter} in res_https.trace
      assert {Refract.Plugs.Blocklist, {:halt, :drop}} in res_https.trace

      udp_80_bad = Packet.udp(src: "10.0.0.2", dst: "198.51.100.42", dport: 80)
      res_udp = Sim.run(AppEgressPolicy, :egress, udp_80_bad, state)
      assert res_udp.action == :drop
      assert res_udp.maps.blocked[0] == 1

      # Same blocked dst IP on port 22 (SSH) or 9090 -> outside scope -> untouched (:pass)!
      ssh_pkt = Packet.tcp(src: "10.0.0.2", dst: "198.51.100.42", dport: 22)
      res_ssh = Sim.run(AppEgressPolicy, :egress, ssh_pkt, state)
      assert res_ssh.action == :pass
      assert Map.get(res_ssh.maps.blocked, 0, 0) == 0
      assert res_ssh.maps.inspected[0] == 1
      assert {Refract.DSL.Scope, :skip} in res_ssh.trace
      refute Enum.any?(res_ssh.trace, fn {mod, _} -> mod == Refract.Plugs.Blocklist end)

      # Scoped port to non-blocked destination -> enters scope, misses blocklist, passes
      https_ok = Packet.tcp(src: "10.0.0.2", dst: "203.0.113.5", dport: 443)
      res_ok = Sim.run(AppEgressPolicy, :egress, https_ok, state)
      assert res_ok.action == :pass
      assert {Refract.DSL.Scope, :enter} in res_ok.trace
      assert {Refract.Plugs.Blocklist, :cont} in res_ok.trace
    end

    test "cgroup L3 simulation accepts both Ethernet-framed Packet.tcp/udp and raw L3 IPv4 packets" do
      state = %{maps: %{bad_cidrs: ["198.51.100.0/24"]}}

      eth_pkt = Packet.tcp(src: "10.0.0.2", dst: "198.51.100.7", dport: 443)
      raw_l3 = Packet.strip_ethernet(eth_pkt)
      assert byte_size(raw_l3) == byte_size(eth_pkt) - 14
      assert Packet.strip_ethernet(raw_l3) == raw_l3
      assert byte_size(Packet.ensure_ethernet(raw_l3)) == byte_size(eth_pkt)
      assert Packet.ensure_ethernet(eth_pkt) == eth_pkt

      res_eth = Sim.run(AppEgressPolicy, :egress, eth_pkt, state)
      res_l3 = Sim.run(AppEgressPolicy, :egress, raw_l3, state)
      assert res_eth.action == :drop
      assert res_l3.action == :drop
      assert res_eth.events.alerts == res_l3.events.alerts

      # IPv6 L3 packet (version == 6, 40B) is NOT treated as invalid by DropInvalid
      ipv6_l3 = <<0x60, 0, 0, 0, 0, 0, 6, 64, 0::128, 0::128>>
      res_v6 = Sim.run(AppEgressPolicy, :egress, ipv6_l3, state)
      assert res_v6.action == :pass

      # Malformed L3 IPv4 (ihl=4) and truncated L3 IPv4 (<20B) are dropped by DropInvalid
      bad_ihl_eth = Packet.ipv4(ihl: 4, proto: 6, payload: <<0::160>>)
      assert Sim.run(AppEgressPolicy, :egress, bad_ihl_eth, state).action == :drop

      assert Sim.run(AppEgressPolicy, :egress, Packet.strip_ethernet(bad_ihl_eth), state).action ==
               :drop

      assert Sim.run(AppEgressPolicy, :egress, <<0x45, 0, 0, 10, 0::48>>, state).action == :drop
    end

    test "scope enforces proto: (:tcp/:udp/:any) and match: (:dport/:sport/:either)" do
      state = %{maps: %{deny_ips: ["192.0.2.50"]}}

      # TCP dport 8080 -> dropped; UDP dport 8080 -> skipped (wrong proto)
      assert Sim.run(
               ScopeVariantsPolicy,
               :ingress,
               Packet.tcp(src: "192.0.2.50", dport: 8080),
               state
             ).action == :drop

      assert Sim.run(
               ScopeVariantsPolicy,
               :ingress,
               Packet.udp(src: "192.0.2.50", dport: 8080),
               state
             ).action == :pass

      # UDP sport 53 -> dropped; UDP dport 53 with other sport -> skipped
      assert Sim.run(
               ScopeVariantsPolicy,
               :ingress,
               Packet.udp(src: "192.0.2.50", sport: 53, dport: 40_000),
               state
             ).action == :drop

      assert Sim.run(
               ScopeVariantsPolicy,
               :ingress,
               Packet.udp(src: "192.0.2.50", sport: 40_000, dport: 53),
               state
             ).action == :pass

      # match: :either matches both sport and dport on TCP or UDP
      assert Sim.run(
               ScopeVariantsPolicy,
               :ingress,
               Packet.tcp(src: "192.0.2.50", sport: 9000, dport: 1234),
               state
             ).action == :drop

      assert Sim.run(
               ScopeVariantsPolicy,
               :ingress,
               Packet.udp(src: "192.0.2.50", sport: 1234, dport: 9000),
               state
             ).action == :drop

      assert Sim.run(
               ScopeVariantsPolicy,
               :ingress,
               Packet.tcp(src: "192.0.2.50", sport: 1234, dport: 5678),
               state
             ).action == :pass
    end

    test "IR static validation rejects invalid scope options and scope inside tracepoint" do
      bad_scope_ir = %IR.Module{
        module: BadScope,
        maps: [],
        programs: [
          %Program{
            name: :cg,
            hook: {:cgroup_skb, :egress},
            default_action: :tx,
            ops: [
              %Op{op: :scope, args: %{proto: :icmp, match: :both, ports: [0, 70_000], ops: []}}
            ]
          },
          %Program{
            name: :tp,
            hook: {:tracepoint, "raw_syscalls/sys_enter"},
            ops: [
              %Op{op: :scope, args: %{proto: :tcp, match: :dport, ports: [80], ops: []}}
            ]
          }
        ]
      }

      assert {:error, errs} = IR.validate(bad_scope_ir)
      assert {:invalid_action, :cg, :cgroup_skb, :tx} in errs
      assert {:invalid_scope_proto, :cg, :icmp} in errs
      assert {:invalid_scope_match, :cg, :both} in errs
      assert {:invalid_port, :cg, 0} in errs
      assert {:invalid_port, :cg, 70_000} in errs
      assert {:packet_op_in_tracepoint, :tp, :scope} in errs
    end
  end

  describe "tracepoint PID filter" do
    test "declares __refract_pid_filter HASH map, emits bpf_get_current_pid_tgid, and simulates PID filtering" do
      elf = PidFilteredAudit.__refract__(:elf)
      maps = PidFilteredAudit.__refract__(:maps)
      pid_map = Enum.find(maps, &(&1.name == "__refract_pid_filter"))

      assert pid_map.kind == :hash
      assert pid_map.key_size == 4
      assert pid_map.value_size == 4
      assert pid_map.hidden == true
      assert :binary.match(elf, "__refract_pid_filter\0") != :nomatch

      dis = Refract.disasm(PidFilteredAudit)
      assert dis =~ "bpf_get_current_pid_tgid (#14)"

      # Sim: allowed PID increments counter, non-matching PID is skipped
      r_hit =
        Sim.run(PidFilteredAudit, :sys_enter, <<>>, %{
          maps: %{__refract_pid_filter: [1234]},
          pid: 1234
        })

      assert r_hit.action == :ok
      assert r_hit.maps.syscalls[0] == 1

      r_skip =
        Sim.run(PidFilteredAudit, :sys_enter, <<>>, %{
          maps: %{__refract_pid_filter: [1234]},
          pid: 5678
        })

      assert r_skip.action == :ok
      assert Map.get(r_skip.maps.syscalls, 0, 0) == 0
      assert r_skip.trace == [{:pid_filter, {:skip, 5678}}]

      # Static pids: option in DSL
      assert Sim.run(StaticPidAudit, :sys_enter, <<>>, %{pid: 4242}).maps.syscalls[0] == 1

      assert Map.get(Sim.run(StaticPidAudit, :sys_enter, <<>>, %{pid: 1111}).maps.syscalls, 0, 0) ==
               0
    end
  end

  describe "OTP child_spec/1, Refract.Supervisor, and Refract.attach/detach" do
    test "generated child_spec/1 assigns deterministic unique IDs per target so multiple instances coexist" do
      spec_a = AppEgressPolicy.child_spec(target: {:cgroup, "/sys/fs/cgroup/app_a"})
      spec_b = AppEgressPolicy.child_spec(target: {:cgroup, "/sys/fs/cgroup/app_b"})
      spec_shorthand = AppEgressPolicy.child_spec({:systemd, "nginx.service"})

      spec_named =
        AppEgressPolicy.child_spec(
          name: :custom_egress,
          target: {:cgroup, "/sys/fs/cgroup/app_a"}
        )

      assert spec_a.id == {AppEgressPolicy, {:cgroup, "/sys/fs/cgroup/app_a"}}
      assert spec_b.id == {AppEgressPolicy, {:cgroup, "/sys/fs/cgroup/app_b"}}
      assert spec_a.id != spec_b.id

      assert spec_a.start ==
               {AppEgressPolicy, :start_link, [[target: {:cgroup, "/sys/fs/cgroup/app_a"}]]}

      assert spec_a.type == :worker
      assert spec_a.restart == :permanent
      assert spec_a.shutdown == 5_000

      assert spec_shorthand.id == {AppEgressPolicy, {:systemd, "nginx.service"}}

      assert spec_shorthand.start ==
               {AppEgressPolicy, :start_link, [[target: {:systemd, "nginx.service"}]]}

      assert spec_named.id == {AppEgressPolicy, :custom_egress}
    end

    test "Refract.Supervisor normalizes target shorthands and Refract.attach/detach tears down in reverse order" do
      assert {AppEgressPolicy, [target: {:xdp, "eth0"}]} =
               BpfSupervisor.normalize_child({AppEgressPolicy, {:xdp, "eth0"}})

      assert {AppEgressPolicy, [target: {:cgroup, "/sys/fs/cgroup/a"}]} =
               BpfSupervisor.normalize_child({AppEgressPolicy, {:cgroup, "/sys/fs/cgroup/a"}})

      assert {AppEgressPolicy, [target: {:systemd, "app.service"}, enable_stats: true]} =
               BpfSupervisor.normalize_child(
                 {AppEgressPolicy, {:systemd, "app.service"}, enable_stats: true}
               )

      # Live OTP Supervisor lifecycle test via Refract.attach/1..2 and Refract.detach/1
      parent = self()

      children = [
        {DummyWorker, id: :w1, notify: parent, tag: :first},
        {DummyWorker, id: :w2, notify: parent, tag: :second}
      ]

      assert {:ok, sup} = Refract.attach(children)
      assert BpfSupervisor.supervisor_process?(sup)
      assert length(Supervisor.which_children(sup)) == 2

      assert :ok = Refract.detach(sup)
      refute Process.alive?(sup)

      # Reverse-order OTP shutdown guarantee
      assert_received {:stopped, :second}
      assert_received {:stopped, :first}

      # Named supervisor via Refract.attach/2 with supervisor options
      sup_name = :"refract_test_sup_#{System.unique_integer([:positive])}"
      assert {:ok, named_sup} = Refract.attach(children, name: sup_name, strategy: :one_for_one)
      assert BpfSupervisor.supervisor_process?(sup_name)
      assert :ok = Refract.detach(sup_name)
      refute Process.alive?(named_sup)
    end

    test "Refract.detach/1 stops a single GenServer cleanly without confusing it with a Supervisor" do
      {:ok, worker} = DummyWorker.start_link(id: :solo, notify: self(), tag: :solo)
      refute BpfSupervisor.supervisor_process?(worker)
      assert :ok = Refract.detach(worker)
      refute Process.alive?(worker)
      assert_received {:stopped, :solo}
    end

    test "Refract.Server and policy attach fail fast on invalid targets before opening ELF" do
      Process.flag(:trap_exit, true)

      assert {:error, {:invalid_cgroup_path, ""}} =
               AppEgressPolicy.attach({:cgroup, ""})

      assert {:error, {:invalid_pid, 0}} =
               AppEgressPolicy.attach({:pid, 0})

      assert {:error, {:invalid_target, :not_a_target}} =
               AppEgressPolicy.start_link(target: :not_a_target)
    end
  end
end
