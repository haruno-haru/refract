defmodule RefractC.DslSigilAndTlsSniTest do
  use ExUnit.Case, async: true

  alias Refract.Compiler.C
  alias Refract.Packet
  alias Refract.Test, as: BpfTest
  alias RefractC.InlineC
  alias RefractC.Sigils

  @has_clang System.find_executable("clang") != nil
  @has_bpftool System.find_executable("bpftool") != nil
  @verify_kernel :os.type() == {:unix, :linux} and System.get_env("REFRACT_VERIFY_KERNEL") == "1"

  describe "sigil_BPFC/2 metadata and #line source mapping" do
    test "captures exact starting line for heredoc and single-line ~BPFC" do
      import Sigils

      single_line = __ENV__.line + 1
      ic1 = ~BPFC"return REFRACT_PASS;"
      assert %InlineC{code: "return REFRACT_PASS;", file: file1, line: ^single_line} = ic1
      assert file1 == __ENV__.file

      heredoc_first_body_line = __ENV__.line + 3

      ic2 = ~BPFC"""
      int x = 1;
      return REFRACT_CONT;
      """

      assert %InlineC{file: file2, line: ^heredoc_first_body_line} = ic2
      assert file2 == __ENV__.file
      assert ic2.code =~ "int x = 1;"
    end

    test "preserves raw C preprocessor lines and escape sequences without Elixir interpolation" do
      import Sigils

      ic = ~BPFC"""
      #ifdef MY_FLAG
      const char *fmt = "hello\n";
      #endif
      """

      assert ic.code =~ "#ifdef MY_FLAG"
      assert ic.code =~ ~S("hello\n")
    end

    @tag skip: not @has_clang
    test "clang syntax error inside ~BPFC pinpoints exact Elixir file and line via #line" do
      err =
        assert_raise CompileError, fn ->
          Code.compile_string(
            """
            defmodule RefractC.BrokenLineMapMod do
              use RefractC, vmlinux_h: false

              xdp :ingress do
                plug ~BPFC\"\"\"
                int good_line = 1;
                undeclared_ident_xyz = 42;
                \"\"\"

                default :pass
              end
            end
            """,
            "my_custom_policy_line_test.ex"
          )
        end

      msg = Exception.message(err)
      assert msg =~ "my_custom_policy_line_test.ex:7:"
      assert msg =~ "undeclared_ident_xyz"
    end
  end

  describe "use RefractC DSL, globals, includes, defines, c_preamble, and plug composition" do
    @tag skip: not @has_clang
    test "compiles full hybrid policy with all global types, includes, defines, c_preamble, and -Werror" do
      inc_dir = Path.join(System.tmp_dir!(), "refractc_inc_#{System.unique_integer([:positive])}")
      File.mkdir_p!(inc_dir)
      on_exit(fn -> File.rm_rf(inc_dir) end)

      File.write!(
        Path.join(inc_dir, "custom_policy_defs.h"),
        """
        #ifndef CUSTOM_POLICY_DEFS_H
        #define CUSTOM_POLICY_DEFS_H
        #define CUSTOM_MAGIC_MASK 0xFFU
        #endif
        """
      )

      mod_name = Module.concat([RefractC, :"HybridAllTypes#{System.unique_integer([:positive])}"])

      Code.compile_string(
        """
        defmodule #{inspect(mod_name)} do
          use RefractC,
            include_dirs: [#{inspect(inc_dir)}],
            includes: ["custom_policy_defs.h"],
            defines: [MAX_PORTS_CNT: 4, ENABLE_FAST_CHECK: true, DISABLED_FLAG: false],
            cflags: ["-Werror"]

          global :target_comm, {:string, 16}, default: "curl"
          global :target_port, :u32, default: 443
          global :watch_ports, {:array, :u16, 4}, default: [80, 443, 8080, 8443]
          global :magic_hdr, {:bytes, 4}, default: <<0xDE, 0xAD, 0xBE, 0xEF>>
          global :debug_mode, :bool, default: false, readonly: false
          global :live_limit, :u64, default: 1000, readonly: false
          global :signed_delta, :i32, default: -7
          global :net_port, :be16, default: 8443
          global :pinned_ipv4, :ipv4, default: "198.51.100.9"
          global :pinned_ipv6, :ipv6, default: "2001:db8::1"
          global :pinned_mac, :mac, default: "aa:bb:cc:dd:ee:ff"

          counter :dropped
          blocklist :bad_ips, type: :lpm_ipv4, max_entries: 128
          stream :alerts, ringbuf_kb: 64

          c_preamble ~BPFC\"\"\"
          static __always_inline int is_watched_port(__u16 port) {
          #ifdef ENABLE_FAST_CHECK
              #pragma unroll
              for (int i = 0; i < MAX_PORTS_CNT; i++) {
                  if (watch_ports[i] == port) return 1;
              }
          #endif
              return 0;
          }
          \"\"\"

          xdp :ingress do
            plug Refract.Plugs.DropInvalid
            drop ipv4(src_in: :bad_ips), count: :dropped, emit: :alerts

            plug ~BPFC\"\"\"
            if (pkt.l4_ok && (pkt.dport == target_port || is_watched_port(pkt.dport))) {
                if ((magic_hdr[0] & CUSTOM_MAGIC_MASK) == 0xDE && target_comm[0] != 0) {
                    __u32 k = 0;
                    __u64 *c = bpf_map_lookup_elem(&dropped, &k);
                    if (c) (*c)++;
                    if (debug_mode && live_limit > 0 && signed_delta < 0 && pkt.dport_be == net_port) {
                        return REFRACT_PASS;
                    }
                    return REFRACT_DROP;
                }
            }
            if (pkt.ipv4_ok && pkt.ipv4_src == pinned_ipv4 && pinned_ipv6[0] == 0x20 && pinned_mac[0] == 0xAA) {
                return REFRACT_STOP;
            }
            return REFRACT_CONT;
            \"\"\"

            plug RefractC.Plugs.InlineC,
              code: ~BPFC\"\"\"
              if (pkt.l4_ok && pkt.dport == 9999) return REFRACT_DROP;
              \"\"\"

            scope ports: [53], proto: :udp do
              drop udp(dport: 53), count: :dropped
            end

            default :pass
          end

          tcx :egress, direction: :egress do
            drop tcp(dport: 25), count: :dropped
            default :pass
          end

          cgroup :app_egress, direction: :egress do
            drop tcp(dport: 23), count: :dropped
            default :pass
          end

          trace :openat, "syscalls/sys_enter_openat", filter_pids: true do
            plug Refract.Plugs.CountTracepoint, map: :tp_hits

            plug ~BPFC\"\"\"
            (void)ctx;
            return REFRACT_CONT;
            \"\"\"
          end
        end
        """,
        "hybrid_all_types_test.ex"
      )

      elf = mod_name.__refract__(:elf)
      c_src = mod_name.__refract__(:c_source)

      assert <<0x7F, "ELF", 2, 1, 1, 0, _pad::64, 1::little-16, 247::little-16, _rest::binary>> =
               elf

      assert mod_name.__refract__(:compiler) == Refract.Compiler.C
      assert is_binary(c_src)
      assert c_src =~ ~s(#include "custom_policy_defs.h")
      assert c_src =~ ~s(const volatile char target_comm[16] = "curl";)
      assert c_src =~ ~s(volatile bool debug_mode = false;)
      assert c_src =~ ~s(#line )
      assert c_src =~ ~s("hybrid_all_types_test.ex")
      assert :binary.match(elf, ".BTF") != :nomatch
      assert :binary.match(elf, "xdp_ingress\0") != :nomatch
      assert :binary.match(elf, "tcx_egress\0") != :nomatch
      assert :binary.match(elf, "cgroup_app_egress\0") != :nomatch
      assert :binary.match(elf, "tp_openat\0") != :nomatch

      assert {:ok, dbg} = mod_name.compile_debug(sample: 10)
      assert <<0x7F, "ELF", _::binary>> = dbg.elf
      assert :binary.match(dbg.elf, "__refract_debug_rb") != :nomatch
    end

    test "misusing RefractC.Plugs.TLSSNI or ~BPFC inside use Refract fails cleanly at compile time" do
      assert_raise CompileError,
                   ~r/RefractC\.Plugs\.TLSSNI requires :refract_c; switch 'use Refract' to 'use RefractC'/,
                   fn ->
                     Code.compile_string("""
                     defmodule RefractC.PureMisuseTLSSNI do
                       use Refract

                       blocklist :blocked_domains, type: :lpm_domain, max_entries: 64

                       tcx :egress, direction: :egress do
                         plug RefractC.Plugs.TLSSNI, domains: :blocked_domains
                         default :pass
                       end
                     end
                     """)
                   end

      assert_raise CompileError,
                   ~r/requires :refract_c; switch 'use Refract' to 'use RefractC'/,
                   fn ->
                     Code.compile_string("""
                     defmodule RefractC.PureMisuseInlineC do
                       use Refract
                       import RefractC.Sigils

                       xdp :ingress do
                         plug ~BPFC\"\"\"
                         return REFRACT_PASS;
                         \"\"\"
                         default :pass
                       end
                     end
                     """)
                   end
    end
  end

  describe "link_objects: validation and static BPF linking" do
    test "validates missing files, non-BPF binaries, and missing bpftool cleanly" do
      fake_bpf_hdr = <<0x7F, "ELF", 2, 1, 1, 0, 0::64, 1::little-16, 247::little-16, 0::384>>

      assert {:error, {:link_object_not_found, "/nonexistent/helper.bpf.o"}} =
               C.link_objects(fake_bpf_hdr, ["/nonexistent/helper.bpf.o"])

      tmp_dir =
        Path.join(System.tmp_dir!(), "refractc_link_test_#{System.unique_integer([:positive])}")

      File.mkdir_p!(tmp_dir)
      on_exit(fn -> File.rm_rf(tmp_dir) end)

      # Fake x86_64 ET_DYN shared object (.so)
      fake_so = Path.join(tmp_dir, "libc.so.6")

      File.write!(
        fake_so,
        <<0x7F, "ELF", 2, 1, 1, 0, 0::64, 3::little-16, 62::little-16, 0::384>>
      )

      assert {:error, {:invalid_link_object, ^fake_so, msg}} =
               C.link_objects(fake_bpf_hdr, [fake_so])

      assert msg =~ "EM_BPF"
      assert msg =~ "userspace"

      # Valid BPF ELF header with bpftool unavailable
      valid_obj = Path.join(tmp_dir, "helper.bpf.o")
      File.write!(valid_obj, fake_bpf_hdr)

      assert {:error, {:bpftool_not_found, _}} =
               C.link_objects(fake_bpf_hdr, [valid_obj], bpftool: nil)
    end

    @tag skip: not (@has_clang and @has_bpftool)
    test "statically links external EM_BPF .bpf.o object via bpftool gen object" do
      tmp_dir =
        Path.join(System.tmp_dir!(), "refractc_real_link_#{System.unique_integer([:positive])}")

      File.mkdir_p!(tmp_dir)
      on_exit(fn -> File.rm_rf(tmp_dir) end)

      helper_src = """
      typedef unsigned short __u16;
      __attribute__((noinline))
      int ext_is_blocked_port(__u16 port) {
          return port == 4444 ? 1 : 0;
      }
      """

      assert {:ok, helper_elf} = C.compile(helper_src, vmlinux: false)
      helper_path = Path.join(tmp_dir, "helper.bpf.o")
      File.write!(helper_path, helper_elf)

      mod_name = Module.concat([RefractC, :"LinkedMod#{System.unique_integer([:positive])}"])

      Code.compile_string("""
      defmodule #{inspect(mod_name)} do
        use RefractC, link_objects: [#{inspect(helper_path)}]

        c_preamble ~BPFC\"\"\"
        extern int ext_is_blocked_port(__u16 port);
        \"\"\"

        xdp :ingress do
          plug ~BPFC\"\"\"
          if (pkt.l4_ok && ext_is_blocked_port(pkt.dport)) {
              return REFRACT_DROP;
          }
          \"\"\"

          default :pass
        end
      end
      """)

      elf = mod_name.__refract__(:elf)

      assert <<0x7F, "ELF", 2, 1, 1, 0, _pad::64, 1::little-16, 247::little-16, _rest::binary>> =
               elf

      assert :binary.match(elf, "ext_is_blocked_port\0") != :nomatch

      if @verify_kernel do
        assert {:ok, res_drop} =
                 BpfTest.run(mod_name, :ingress, Packet.tcp(dport: 4444), mode: :kernel)

        assert res_drop.action == :drop

        assert {:ok, res_pass} =
                 BpfTest.run(mod_name, :ingress, Packet.tcp(dport: 443), mode: :kernel)

        assert res_pass.action == :pass
      end
    end
  end

  describe "RefractC.Plugs.TLSSNI (C CO-RE bpf_iter_num 64-ext, IPv6/VLAN, TPROXY)" do
    test "validates options strictly" do
      assert_raise ArgumentError, ~r/requires :domains/, fn ->
        RefractC.Plugs.TLSSNI.init([])
      end

      assert_raise ArgumentError, ~r/:max_extensions/, fn ->
        RefractC.Plugs.TLSSNI.init(domains: :d, max_extensions: 65)
      end

      assert_raise ArgumentError, ~r/tproxy_port/, fn ->
        RefractC.Plugs.TLSSNI.init(domains: :d, split_action: :tproxy)
      end

      cfg =
        RefractC.Plugs.TLSSNI.init(
          domains: :blocked_domains,
          split_action: {:tproxy, 15_001},
          max_extensions: 64,
          ipv6: true,
          vlan: true
        )

      assert cfg.tproxy_port == 15_001
      assert cfg.tproxy_mark == 15_001
      assert cfg.max_extensions == 64
      assert cfg.ipv6 == true
      assert cfg.vlan == true
    end

    @tag skip: not @has_clang
    test "compiles 64-ext IPv6+VLAN+TPROXY TLSSNI cleanly with -Werror and verifies kernel when enabled" do
      mod_name = Module.concat([RefractC, :"FullSNIPolicy#{System.unique_integer([:positive])}"])

      Code.compile_string("""
      defmodule #{inspect(mod_name)} do
        use RefractC, cflags: ["-Werror"]

        blocklist :blocked_domains, type: :lpm_domain, max_entries: 1024
        counter :sni_blocked
        stream :sni_alerts, ringbuf_kb: 256

        tcx :egress, direction: :egress do
          plug RefractC.Plugs.TLSSNI,
            domains: :blocked_domains,
            mode: :blocklist,
            max_extensions: 64,
            ipv6: true,
            vlan: true,
            ech_action: :drop,
            split_action: :drop,
            count: :sni_blocked,
            emit: :sni_alerts

          default :pass
        end

        cgroup :app_egress, direction: :egress do
          plug RefractC.Plugs.TLSSNI,
            domains: :blocked_domains,
            mode: :blocklist,
            max_extensions: 64,
            ipv6: true,
            split_action: {:tproxy, 15001},
            emit: :sni_alerts

          default :pass
        end
      end
      """)

      elf = mod_name.__refract__(:elf)
      c_src = mod_name.__refract__(:c_source)

      assert <<0x7F, "ELF", 2, 1, 1, 0, _pad::64, 1::little-16, 247::little-16, _rest::binary>> =
               elf

      assert c_src =~ "bpf_for(__ext_i, 0, 64)"
      assert c_src =~ "ETH_P_IPV6"
      assert c_src =~ "ETH_P_8021Q"
      assert c_src =~ "tlssni_tproxy_port"
      assert c_src =~ "15001"
      assert :binary.match(elf, "bpf_iter_num_new") != :nomatch
      assert :binary.match(elf, "__refract_sni_flows") != :nomatch

      if @verify_kernel do
        rules = ["evil.example.com", "*.blocked.org"]
        many_exts = for i <- 1..32, do: {0x0010 + i, <<i::16, 0xAA, 0xBB>>}

        # 1. IPv4 ClientHello with 32 extensions before SNI (exceeds 16-ext pure cap!)
        pkt_32ext =
          Packet.tls_client_hello(
            sni: "a.b.c.d.e.f.blocked.org",
            extra_extensions: many_exts,
            sport: 51_001
          )

        assert {:ok, r1} =
                 BpfTest.run(mod_name, :egress, pkt_32ext,
                   mode: :kernel,
                   maps: %{blocked_domains: rules}
                 )

        assert r1.action == :drop

        # 2. IPv6 + 802.1Q VLAN ClientHello blocked
        pkt6_vlan =
          Packet.tls_client_hello6(
            sni: "evil.example.com",
            vlan: 100,
            extra_extensions: many_exts,
            sport: 51_002
          )

        assert {:ok, r2} =
                 BpfTest.run(mod_name, :egress, pkt6_vlan,
                   mode: :kernel,
                   maps: %{blocked_domains: rules}
                 )

        assert r2.action == :drop

        # 3. IPv6 allowed ClientHello passes
        pkt6_ok = Packet.tls_client_hello6(sni: "api.github.com", sport: 51_003)

        assert {:ok, r3} =
                 BpfTest.run(mod_name, :egress, pkt6_ok,
                   mode: :kernel,
                   maps: %{blocked_domains: rules}
                 )

        assert r3.action == :pass

        # 4. ECH dropped even on allowed outer SNI
        pkt_ech = Packet.tls_client_hello(sni: "api.github.com", ech: true, sport: 51_004)

        assert {:ok, r4} =
                 BpfTest.run(mod_name, :egress, pkt_ech,
                   mode: :kernel,
                   maps: %{blocked_domains: rules}
                 )

        assert r4.action == :drop

        # 5. Split ClientHello dropped on :egress, punted (passes w/ mark) on :app_egress
        pkt_split =
          Packet.tls_client_hello(sni: "api.github.com", split_before_sni: true, sport: 51_005)

        assert {:ok, r5} =
                 BpfTest.run(mod_name, :egress, pkt_split,
                   mode: :kernel,
                   maps: %{blocked_domains: rules}
                 )

        assert r5.action == :drop

        assert {:ok, r6} =
                 BpfTest.run(mod_name, :app_egress, pkt_split,
                   mode: :kernel,
                   maps: %{blocked_domains: rules}
                 )

        assert r6.action == :pass
      end
    end
  end
end
