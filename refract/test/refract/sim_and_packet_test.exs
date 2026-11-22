defmodule Refract.SimAndPacketTest do
  use ExUnit.Case, async: true

  alias Refract.Packet
  alias Refract.Sim

  defmodule SimGateway do
    use Refract

    counter(:blocked_dns)
    counter(:traffic, bytes: true)
    counter(:openat_hits)
    blocklist(:cidr_bl, type: :lpm_ipv4, max_entries: 10_000)
    blocklist(:exact_bl, type: :lru_hash, max_entries: 4_096)
    stream(:alerts, ringbuf_kb: 256)

    xdp :ingress do
      plug(Refract.Plugs.CountPackets, map: :traffic, bytes: true)
      plug(Refract.Plugs.DropInvalid)
      drop(ipv4(src_in: :cidr_bl), count: :blocked_dns, emit: :alerts)
      drop(ipv4(src_in: :exact_bl), count: :blocked_dns)
      drop(udp(dport: 53), count: :blocked_dns, emit: :alerts)
      pass(tcp(dport: 443))
      plug(Refract.Plugs.SampleRingBuf, stream: :alerts, every: 3)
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

  test "Packet constructs valid Ethernet/IPv4/UDP/TCP frames, LPM keys, and 16-byte events" do
    udp_pkt =
      Packet.udp(src: "192.0.2.10", dst: "198.51.100.20", sport: 40_000, dport: 53, payload: "hi")

    assert byte_size(udp_pkt) == 14 + 20 + 8 + 2
    assert <<_dmac::48, _smac::48, 0x0800::big-16, 0x45::8, _::binary>> = udp_pkt

    tcp_pkt = Packet.tcp(src: {192, 0, 2, 1}, dst: {198, 51, 100, 1}, sport: 12_345, dport: 443)
    assert byte_size(tcp_pkt) == 14 + 20 + 20

    assert {:ok, <<8::little-32, 10, 0, 0, 0>>} = Packet.encode_lpm_key("10.1.2.3/8")
    assert {:ok, <<24::little-32, 203, 0, 113, 0>>} = Packet.encode_lpm_key("203.0.113.42", 24)
    assert {:error, _} = Packet.parse_cidr("10.0.0.1/33")
    assert {:error, _} = Packet.parse_ipv4("999.0.0.1")

    ev_bin = Packet.encode_event(4, :drop, <<10, 0, 0, 5>>, <<198, 51, 100, 1>>, 54_321, 53)
    assert byte_size(ev_bin) == 16
    assert {:ok, ev} = Packet.decode_event(ev_bin)
    assert ev.plug_id == 4
    assert ev.action == :drop
    assert ev.src_ip == "10.0.0.5"
    assert ev.dst_ip == "198.51.100.1"
    assert ev.sport == 54_321
    assert ev.dport == 53
  end

  test "Sim traces UDP/53 drop, TCP/443 pass, exact IPv4 blocklist, and CIDR 10.0.0.0/8 LPM drop" do
    # 1. UDP/53 drop with counter + RingBuf event
    dns_pkt = Packet.udp(src: "192.0.2.55", dst: "198.51.100.1", sport: 42_000, dport: 53)
    res_dns = Sim.run(SimGateway, :ingress, dns_pkt)

    assert res_dns.action == :drop

    assert res_dns.trace == [
             {Refract.Plugs.CountPackets, :cont},
             {Refract.Plugs.DropInvalid, :cont},
             {Refract.Plugs.Blocklist, :cont},
             {Refract.Plugs.Blocklist, :cont},
             {Refract.Plugs.DropUDP, {:halt, :drop}}
           ]

    assert res_dns.maps.blocked_dns[0] == 1
    assert res_dns.maps.traffic[0] == 1
    assert res_dns.maps.traffic[1] == byte_size(dns_pkt)
    assert length(res_dns.ringbuf.alerts) == 1
    assert [ev] = res_dns.events.alerts
    assert ev.action == :drop
    assert ev.src_ip == "192.0.2.55"
    assert ev.dport == 53
    assert res_dns.drops.alerts == 0

    # 2. TCP/443 pass short-circuits before SampleRingBuf
    https_pkt = Packet.tcp(src: "192.0.2.55", dst: "198.51.100.1", sport: 50_000, dport: 443)
    res_https = Sim.run(SimGateway, :ingress, https_pkt)

    assert res_https.action == :pass

    assert res_https.trace == [
             {Refract.Plugs.CountPackets, :cont},
             {Refract.Plugs.DropInvalid, :cont},
             {Refract.Plugs.Blocklist, :cont},
             {Refract.Plugs.Blocklist, :cont},
             {Refract.Plugs.DropUDP, :cont},
             {Refract.Plugs.PassTCP, {:halt, :pass}}
           ]

    assert res_https.ringbuf.alerts == []

    # 3. CIDR 10.0.0.0/8 LPM blocklist drop (both string CIDR and 8-byte binary LPM key)
    {:ok, bin_lpm_key} = Packet.encode_lpm_key("203.0.113.128/25")
    cidr_state = %{maps: %{cidr_bl: ["10.0.0.0/8", bin_lpm_key]}}

    bad_10_pkt = Packet.tcp(src: "10.42.99.7", dst: "198.51.100.1", dport: 443)
    res_10 = Sim.run(SimGateway, :ingress, bad_10_pkt, cidr_state)
    assert res_10.action == :drop
    assert List.last(res_10.trace) == {Refract.Plugs.Blocklist, {:halt, :drop}}
    assert res_10.maps.blocked_dns[0] == 1
    assert length(res_10.ringbuf.alerts) == 1

    bad_203_pkt = Packet.udp(src: "203.0.113.200", dst: "198.51.100.1", dport: 8080)
    assert Sim.run(SimGateway, :ingress, bad_203_pkt, cidr_state).action == :drop

    good_203_pkt = Packet.udp(src: "203.0.113.10", dst: "198.51.100.1", dport: 8080)
    assert Sim.run(SimGateway, :ingress, good_203_pkt, cidr_state).action == :pass

    # 4. Exact IPv4 blocklist (:lru_hash) hit and miss
    exact_state = %{maps: %{exact_bl: MapSet.new(["192.0.2.99"])}}
    exact_hit_pkt = Packet.tcp(src: "192.0.2.99", dst: "198.51.100.1", dport: 443)
    assert Sim.run(SimGateway, :ingress, exact_hit_pkt, exact_state).action == :drop

    exact_miss_pkt = Packet.tcp(src: "192.0.2.100", dst: "198.51.100.1", dport: 443)
    assert Sim.run(SimGateway, :ingress, exact_miss_pkt, exact_state).action == :pass
  end

  test "DropInvalid drops truncated frames, short IPv4, and ihl < 5, while passing ARP and IPv4 options" do
    # < 14B Ethernet frame
    short_eth = Packet.raw(size: 10)
    res_short = Sim.run(SimGateway, :ingress, short_eth)
    assert res_short.action == :drop
    assert List.last(res_short.trace) == {Refract.Plugs.DropInvalid, {:halt, :drop}}

    # EtherType 0x0800 but < 34B
    short_ip = Packet.raw(size: 24, ethertype: 0x0800)
    assert Sim.run(SimGateway, :ingress, short_ip).action == :drop

    # Malformed IPv4 with ihl = 4
    bad_ihl = Packet.ipv4(ihl: 4, proto: 17, payload: <<0::64>>)
    assert Sim.run(SimGateway, :ingress, bad_ihl).action == :drop

    # Non-IPv4 ARP frame (0x0806, 42B) passes DropInvalid
    arp_frame = Packet.raw(size: 42, ethertype: 0x0806)
    res_arp = Sim.run(SimGateway, :ingress, arp_frame)
    assert res_arp.action == :pass
    assert {Refract.Plugs.DropInvalid, :cont} in res_arp.trace

    # IPv4 packet with options (ihl = 6 -> 24B IPv4 header) still matches UDP/53 at offset 38
    opt_dns = Packet.udp(ihl: 6, dport: 53)
    assert Sim.run(SimGateway, :ingress, opt_dns).action == :drop
  end

  test "hidden ringbuf_drops counter increments when RingBuf is full and SampleRingBuf honors every: N" do
    dns_pkt = Packet.udp(src: "192.0.2.7", dst: "198.51.100.1", dport: 53)

    # RingBuf capacity = 1: first event succeeds, second and third increment drops + hidden PERCPU counter
    st0 = %{ringbuf_capacity: %{alerts: 1}}
    st1 = Sim.run(SimGateway, :ingress, dns_pkt, st0)
    assert length(st1.ringbuf.alerts) == 1
    assert st1.drops.alerts == 0
    assert Map.get(st1.maps[:__refract_rb_drops_alerts], 0, 0) == 0

    st2 = Sim.run(SimGateway, :ingress, dns_pkt, st1)
    st3 = Sim.run(SimGateway, :ingress, dns_pkt, st2)
    assert length(st3.ringbuf.alerts) == 1
    assert st3.drops.alerts == 2
    assert st3.maps[:__refract_rb_drops_alerts][0] == 2

    # SampleRingBuf(every: 3) on unmatched UDP/8080 packets: emits on packet 1 and 4
    other_pkt = Packet.udp(src: "192.0.2.8", dst: "198.51.100.1", dport: 8080)
    s1 = Sim.run(SimGateway, :ingress, other_pkt)
    assert length(s1.ringbuf.alerts) == 1

    s2 = Sim.run(SimGateway, :ingress, other_pkt, s1)
    assert length(s2.ringbuf.alerts) == 1

    s3 = Sim.run(SimGateway, :ingress, other_pkt, s2)
    assert length(s3.ringbuf.alerts) == 1

    s4 = Sim.run(SimGateway, :ingress, other_pkt, s3)
    assert length(s4.ringbuf.alerts) == 2
  end

  test "debug_trace captures per-plug decision events and supports tcx and trace hooks" do
    dns_pkt = Packet.udp(src: "192.0.2.9", dst: "198.51.100.1", dport: 53)
    res_dbg = Sim.run(SimGateway, :ingress, dns_pkt, %{debug_trace: true})

    assert res_dbg.action == :drop
    dbg_events = res_dbg.events[:__refract_debug_rb]
    assert length(dbg_events) == 5
    assert Enum.map(dbg_events, & &1.action) == [:cont, :cont, :cont, :cont, :drop]
    assert Enum.map(dbg_events, & &1.plug_id) == [1, 2, 3, 4, 5]

    # Full debug RingBuf increments hidden debug drop counter
    res_dbg_full =
      Sim.run(SimGateway, :ingress, dns_pkt, %{
        debug_trace: true,
        ringbuf_capacity: %{__refract_debug_rb: 2}
      })

    assert length(res_dbg_full.ringbuf[:__refract_debug_rb]) == 2
    assert res_dbg_full.drops[:__refract_debug_rb] == 3
    assert res_dbg_full.maps[:__refract_rb_drops___refract_debug_rb][0] == 3

    # TCX egress hook
    smtp_pkt = Packet.tcp(src: "192.0.2.9", dst: "198.51.100.1", dport: 25)
    assert Sim.run(SimGateway, :egress, smtp_pkt).action == :drop

    web_pkt = Packet.tcp(src: "192.0.2.9", dst: "198.51.100.1", dport: 80)
    assert Sim.run(SimGateway, :egress, web_pkt).action == :pass

    # Tracepoint hook
    tp1 = Sim.run(SimGateway, :openat, <<>>)
    tp2 = Sim.run(SimGateway, :openat, <<>>, tp1)
    assert tp2.action == :ok
    assert tp2.maps.openat_hits[0] == 2
  end
end
