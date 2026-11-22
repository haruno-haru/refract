defmodule Refract.TLSSNITest do
  use ExUnit.Case, async: true

  alias Refract.Disasm
  alias Refract.IR
  alias Refract.Packet
  alias Refract.Sim
  alias Refract.Test, as: BpfTest

  defmodule EgressBlocklistPolicy do
    use Refract

    blocklist :blocked_domains, type: :lpm_domain, max_entries: 1024
    counter :sni_blocked
    stream :sni_alerts, ringbuf_kb: 256

    tcx :egress, direction: :egress do
      plug Refract.Plugs.TLSSNI,
        domains: :blocked_domains,
        mode: :blocklist,
        ech_action: :pass,
        split_action: :pass,
        count: :sni_blocked,
        emit: :sni_alerts

      default :pass
    end
  end

  defmodule StrictAllowlistPolicy do
    use Refract

    allowlist :allowed_domains, type: :lpm_domain, max_entries: 1024
    counter :sni_denied

    tcx :egress, direction: :egress do
      plug Refract.Plugs.TLSSNI,
        domains: :allowed_domains,
        mode: :allowlist,
        ech_action: :drop,
        split_action: :drop,
        count: :sni_denied

      default :pass
    end
  end

  defmodule SplitAlertPolicy do
    use Refract

    blocklist :blocked_domains, type: :lpm_domain, max_entries: 128
    stream :split_events, ringbuf_kb: 256

    cgroup :egress, direction: :egress do
      plug Refract.Plugs.TLSSNI,
        domains: :blocked_domains,
        split_action: :alert,
        emit: :split_events

      default :pass
    end
  end

  describe "compilation, BTF, disassembly, and static IR validation" do
    test "compiles zero-clang ELF64 + BTF with {:lpm_bytes, 256} and bpf_skb_load_bytes" do
      elf = EgressBlocklistPolicy.__refract__(:elf)
      assert <<0x7F, "ELF", _::binary>> = elf
      assert :binary.match(elf, "refract_lpm_bytes_256") != :nomatch
      assert :binary.match(elf, "__refract_sni_scratch") != :nomatch
      assert :binary.match(elf, "__refract_sni_flows") != :nomatch

      asm = Disasm.disasm(EgressBlocklistPolicy)
      assert asm =~ "bpf_skb_load_bytes"
      assert asm =~ "bpf_map_lookup_elem"
      assert asm =~ "bpf_map_update_elem"
      assert asm =~ "bpf_map_delete_elem"

      assert EgressBlocklistPolicy.__refract__(:meta).stack_bytes.egress <= 512
    end

    test "rejects :tls_sni on unsupported :xdp and :tracepoint hooks" do
      bad_xdp = %IR.Module{
        maps: [IR.blocklist_map(:blocked_domains, type: :lpm_domain)],
        programs: [
          %IR.Program{
            name: :ingress,
            hook: :xdp,
            ops: [%IR.Op{op: :tls_sni, args: %{map: :blocked_domains}}]
          }
        ]
      }

      assert {:error, errors} = IR.validate(bad_xdp)

      assert Enum.any?(
               errors,
               &match?({:unsupported_hook_for_op, :ingress, :tls_sni, :xdp, _}, &1)
             )
    end
  end

  describe "Packet.tls_client_hello/1 and Sim blocklist/allowlist parity" do
    test "blocks exact, case-insensitive, trailing-dot, and deep wildcard domains while passing non-matches" do
      rules = ["evil.example.com", "*.blocked.org"]

      # Exact match
      res1 =
        Sim.run(
          EgressBlocklistPolicy,
          :egress,
          Packet.tls_client_hello(sni: "evil.example.com"),
          %{
            maps: %{blocked_domains: rules}
          }
        )

      assert res1.action == :drop
      assert res1.maps.sni_blocked[0] == 1
      assert length(res1.events.sni_alerts) == 1

      # Case-insensitive + trailing dot
      res2 =
        Sim.run(
          EgressBlocklistPolicy,
          :egress,
          Packet.tls_client_hello(sni: "EvIl.ExAmPlE.CoM.", sport: 54_322),
          %{maps: %{blocked_domains: rules}}
        )

      assert res2.action == :drop

      # Exact rule does NOT match subdomain
      res3 =
        Sim.run(
          EgressBlocklistPolicy,
          :egress,
          Packet.tls_client_hello(sni: "sub.evil.example.com", sport: 54_323),
          %{maps: %{blocked_domains: rules}}
        )

      assert res3.action == :pass

      # 8-label deep wildcard match
      res4 =
        Sim.run(
          EgressBlocklistPolicy,
          :egress,
          Packet.tls_client_hello(sni: "a.b.c.d.e.f.blocked.org", sport: 54_324),
          %{maps: %{blocked_domains: rules}}
        )

      assert res4.action == :drop

      # Wildcard *.blocked.org does NOT match apex blocked.org or suffix notblocked.org
      for safe_host <- ["blocked.org", "notblocked.org", "api.github.com"] do
        res =
          Sim.run(
            EgressBlocklistPolicy,
            :egress,
            Packet.tls_client_hello(sni: safe_host, sport: 54_325),
            %{maps: %{blocked_domains: rules}}
          )

        assert res.action == :pass, "expected #{safe_host} to pass"
      end
    end

    test "caches 5-tuple verdicts in LRU_HASH and resets cache on TCP SYN" do
      rules = ["evil.example.com"]

      hello =
        Packet.tls_client_hello(
          sni: "evil.example.com",
          src: "192.0.2.10",
          dst: "198.51.100.20",
          sport: 40_000,
          dport: 443
        )

      data_pkt =
        Packet.tcp(
          src: "192.0.2.10",
          dst: "198.51.100.20",
          sport: 40_000,
          dport: 443,
          flags: 0x18,
          payload: "opaque-tls-app-data"
        )

      syn_pkt =
        Packet.tcp(
          src: "192.0.2.10",
          dst: "198.51.100.20",
          sport: 40_000,
          dport: 443,
          flags: 0x02
        )

      good_hello =
        Packet.tls_client_hello(
          sni: "api.github.com",
          src: "192.0.2.10",
          dst: "198.51.100.20",
          sport: 40_000,
          dport: 443
        )

      # 1. Blocked ClientHello caches verdict=2
      s1 = Sim.run(EgressBlocklistPolicy, :egress, hello, %{maps: %{blocked_domains: rules}})
      assert s1.action == :drop

      # 2. Subsequent non-ClientHello data packet on same 5-tuple is dropped from cache
      s2 = Sim.run(EgressBlocklistPolicy, :egress, data_pkt, s1)
      assert s2.action == :drop
      assert s2.maps.sni_blocked[0] == 2

      # 3. TCP SYN on reused ephemeral port clears stale cache entry
      s3 = Sim.run(EgressBlocklistPolicy, :egress, syn_pkt, s2)
      assert s3.action == :pass

      # 4. New connection with allowed SNI on same 5-tuple now passes!
      s4 = Sim.run(EgressBlocklistPolicy, :egress, good_hello, s3)
      assert s4.action == :pass
    end

    test "handles allowlist mode, ECH (before and after SNI), split ClientHello, and PQ large ClientHello" do
      allowed = ["api.github.com", "*.trusted.internal"]

      # Allowlist match passes
      r_ok =
        Sim.run(
          StrictAllowlistPolicy,
          :egress,
          Packet.tls_client_hello(sni: "sub.trusted.internal"),
          %{
            maps: %{allowed_domains: allowed}
          }
        )

      assert r_ok.action == :pass

      # Allowlist miss drops
      r_miss =
        Sim.run(
          StrictAllowlistPolicy,
          :egress,
          Packet.tls_client_hello(sni: "unknown.example.net"),
          %{
            maps: %{allowed_domains: allowed}
          }
        )

      assert r_miss.action == :drop

      # ECH dropped even when outer SNI is allowlisted (both orderings!)
      for ech_first? <- [true, false] do
        pkt =
          Packet.tls_client_hello(
            sni: "api.github.com",
            ech: true,
            ech_before_sni: ech_first?
          )

        r_ech = Sim.run(StrictAllowlistPolicy, :egress, pkt, %{maps: %{allowed_domains: allowed}})
        assert r_ech.action == :drop
      end

      # Split ClientHello dropped when split_action: :drop
      split_pkt = Packet.tls_client_hello(sni: "api.github.com", split_before_sni: true)

      r_split =
        Sim.run(StrictAllowlistPolicy, :egress, split_pkt, %{maps: %{allowed_domains: allowed}})

      assert r_split.action == :drop

      # Split ClientHello emits RingBuf alert and passes when split_action: :alert on cgroup_skb
      r_alert = Sim.run(SplitAlertPolicy, :egress, split_pkt, %{maps: %{blocked_domains: []}})
      assert r_alert.action == :pass
      assert length(r_alert.events.split_events) == 1

      # PQ large ClientHello (>1536B total due to trailing ML-KEM key_share) still parses SNI near start!
      pq_pkt =
        Packet.tls_client_hello(
          sni: "evil.example.com",
          trailing_extensions: [{0x0033, :binary.copy(<<0xAA>>, 1500)}]
        )

      r_pq =
        Sim.run(EgressBlocklistPolicy, :egress, pq_pkt, %{
          maps: %{blocked_domains: ["evil.example.com"]}
        })

      assert r_pq.action == :drop
    end

    test "Refract.Test.run! executes TLSSNI cleanly in :sim mode (and :both on Linux)" do
      mode =
        if :os.type() == {:unix, :linux} and System.get_env("REFRACT_VERIFY_KERNEL") == "1",
          do: :both,
          else: :sim

      res =
        BpfTest.run!(
          EgressBlocklistPolicy,
          :egress,
          Packet.tls_client_hello(sni: "sub.blocked.org"),
          mode: mode,
          maps: %{blocked_domains: ["*.blocked.org"]}
        )

      assert res.action == :drop
    end
  end
end
