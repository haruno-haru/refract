defmodule Refract.TestAndIntegrationTest do
  use ExUnit.Case, async: true

  alias Refract.Packet
  alias Refract.Test, as: BpfTest

  defmodule MultiHookGateway do
    use Refract

    counter :blocked_dns
    counter :seen_pkts
    blocklist :bad_cidrs, type: :lpm_ipv4, max_entries: 128
    stream :alerts, ringbuf_kb: 64

    xdp :ingress do
      plug Refract.Plugs.DropInvalid
      drop ipv4(src_in: :bad_cidrs), count: :blocked_dns
      drop udp(dport: 53), count: :blocked_dns, emit: :alerts
      plug Refract.Plugs.CountPackets, map: :seen_pkts
      pass tcp(dport: 443)
      default :pass
    end

    tcx :egress, direction: :egress do
      drop tcp(dport: 25)
      default :pass
    end
  end

  describe "Refract.Test mode resolution and action decoding" do
    test "resolves :auto mode for macOS and Linux" do
      assert {:ok, :sim} = BpfTest.resolve_mode([], {:unix, :darwin})
      assert {:ok, :sim} = BpfTest.resolve_mode([verify_kernel: true], {:unix, :darwin})
      assert {:ok, :sim} = BpfTest.resolve_mode([], {:unix, :linux})
      assert {:ok, :both} = BpfTest.resolve_mode([verify_kernel: true], {:unix, :linux})
      assert {:ok, :sim} = BpfTest.resolve_mode([mode: :sim], {:unix, :linux})
      assert {:ok, :kernel} = BpfTest.resolve_mode([mode: :kernel], {:unix, :linux})
      assert {:ok, :both} = BpfTest.resolve_mode([mode: :both], {:unix, :linux})

      assert {:error, {:invalid_test_mode, :bogus}} =
               BpfTest.resolve_mode([mode: :bogus], {:unix, :linux})
    end

    test "decodes XDP, TCX, and tracepoint return codes" do
      assert BpfTest.decode_hook_action(:xdp, 0) == :aborted
      assert BpfTest.decode_hook_action(:xdp, 1) == :drop
      assert BpfTest.decode_hook_action(:xdp, 2) == :pass
      assert BpfTest.decode_hook_action(:xdp, 3) == :tx
      assert BpfTest.decode_hook_action(:xdp, 4) == :redirect
      assert BpfTest.decode_hook_action(:xdp, 99) == {:raw, 99}

      assert BpfTest.decode_hook_action({:tcx, :egress}, 0) == :pass
      assert BpfTest.decode_hook_action({:tcx, :egress}, 2) == :drop
      assert BpfTest.decode_hook_action({:tcx, :egress}, 7) == :redirect
      assert BpfTest.decode_hook_action({:tcx, :egress}, 0xFFFF_FFFF) == :next
      assert BpfTest.decode_hook_action({:tcx, :ingress}, 42) == {:raw, 42}

      assert BpfTest.decode_hook_action({:tracepoint, "raw_syscalls/sys_enter"}, 0) == :ok
      assert BpfTest.decode_hook_action({:tracepoint, "raw_syscalls/sys_enter"}, 5) == {:raw, 5}
    end
  end

  describe "Refract.Test :sim and :auto execution" do
    test "executes multi-hook use Refract module via Refract.Test and Refract.test_run" do
      dns_pkt = Packet.udp(src: "10.98.1.2", dst: "198.51.100.1", dport: 53)
      https_pkt = Packet.tcp(src: "10.98.1.2", dst: "198.51.100.1", dport: 443)
      cidr_pkt = Packet.tcp(src: "10.99.1.2", dst: "198.51.100.1", dport: 443)
      smtp_pkt = Packet.tcp(src: "10.98.1.2", dst: "198.51.100.1", dport: 25)
      short_pkt = Packet.raw(size: 10)

      {:ok, dns_res} = BpfTest.run(MultiHookGateway, :ingress, dns_pkt, mode: :sim)
      assert dns_res.mode == :sim
      assert dns_res.action == :drop
      assert dns_res.maps[:blocked_dns][0] == 1
      assert length(dns_res.events[:alerts]) == 1

      {:ok, https_res} =
        Refract.test_run(MultiHookGateway, :ingress, https_pkt,
          mode: :sim,
          maps: %{bad_cidrs: ["10.99.0.0/16"]}
        )

      assert https_res.mode == :sim
      assert https_res.action == :pass
      assert https_res.maps[:seen_pkts][0] == 1

      cidr_res =
        BpfTest.run!(MultiHookGateway, :ingress, cidr_pkt,
          mode: :sim,
          maps: %{bad_cidrs: ["10.99.0.0/16"]}
        )

      assert cidr_res.action == :drop
      assert cidr_res.maps[:blocked_dns][0] == 1

      {:ok, short_res} = BpfTest.run(MultiHookGateway, :ingress, short_pkt, mode: :sim)
      assert short_res.action == :drop

      {:ok, smtp_res} = BpfTest.run(MultiHookGateway, :egress, smtp_pkt, mode: :sim)
      assert smtp_res.action == :drop

      {:ok, egress_https} = BpfTest.run(MultiHookGateway, :egress, https_pkt, mode: :sim)
      assert egress_https.action == :pass
    end

    test "returns clean error on unknown hook" do
      pkt = Packet.tcp(dport: 443)

      assert {:error, {:invalid_target, msg}} =
               BpfTest.run(MultiHookGateway, :nonexistent, pkt, mode: :sim)

      assert msg =~ "unknown hook"
    end
  end

  describe "top-level Refract facades" do
    test "exposes probe/0, debug/1..2, undebug/1, test_run/3..4, and prog_dump/1..2" do
      {:ok, caps} = Refract.probe()
      assert is_map(caps)
      assert is_atom(caps.platform)
      assert is_boolean(caps.supported)

      assert function_exported?(Refract, :probe, 0)
      assert function_exported?(Refract, :debug, 1)
      assert function_exported?(Refract, :debug, 2)
      assert function_exported?(Refract, :undebug, 1)
      assert function_exported?(Refract, :test_run, 3)
      assert function_exported?(Refract, :test_run, 4)
      assert function_exported?(Refract, :prog_dump, 1)
      assert function_exported?(Refract, :prog_dump, 2)
    end

    test "rejects empty hooks list in Server.start_link" do
      Process.flag(:trap_exit, true)

      assert {:error, :empty_hooks} =
               Refract.Server.start_link(module: MultiHookGateway, hooks: [])
    end
  end
end
