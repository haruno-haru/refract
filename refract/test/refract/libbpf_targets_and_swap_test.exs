defmodule Refract.LibbpfTargetsAndSwapTest do
  use ExUnit.Case, async: true

  alias Refract.Link
  alias Refract.Map, as: BpfMap
  alias Refract.Probe
  alias Refract.Server
  alias Refract.Target

  describe "Target extensions and preload attach targets" do
    test "recognizes all tracing, kprobe, uprobe, LSM, raw_tracepoint, freplace, iter, and :auto targets" do
      targets = [
        :auto,
        :iter,
        {:iter, []},
        {:kprobe, "do_sys_openat2"},
        {:kprobe, "do_sys_openat2", offset: 4, cookie: 99},
        {:kretprobe, "do_sys_openat2"},
        {:uprobe, "/usr/lib/libc.so.6", "malloc"},
        {:uprobe, "/usr/lib/libc.so.6", 0x1234, pid: 42},
        {:uretprobe, "/usr/lib/libc.so.6", "malloc"},
        {:fentry, "do_sys_openat2"},
        {:fexit, "do_sys_openat2"},
        {:fmod_ret, "security_bprm_check"},
        {:lsm, "file_open"},
        {:raw_tracepoint, "sched_switch"},
        {:freplace, 7, "xdp_entry"}
      ]

      for t <- targets do
        assert Target.target?(t), "expected Target.target?(#{inspect(t)}) to be true"
        assert {:ok, _} = Target.resolve(t)
      end

      assert Target.preload_attach_target({:fentry, "do_sys_openat2"}) ==
               {:ok, {0, "do_sys_openat2"}}

      assert Target.preload_attach_target({:fexit, "tcp_v4_connect"}) ==
               {:ok, {0, "tcp_v4_connect"}}

      assert Target.preload_attach_target({:fmod_ret, "bprm_check"}) == {:ok, {0, "bprm_check"}}
      assert Target.preload_attach_target({:lsm, "file_open"}) == {:ok, {0, "file_open"}}
      assert Target.preload_attach_target({:freplace, 9, "target_fn"}) == {:ok, {9, "target_fn"}}
      assert Target.preload_attach_target({:kprobe, "do_sys_openat2"}) == :none
      assert Target.preload_attach_target(:auto) == :none
    end

    test "parses /proc/<pid>/maps to locate shared libraries" do
      sample_maps = """
      55c2a000-55c2f000 r-xp 00000000 08:01 12345 /usr/bin/app
      7f8a1000-7f8b0000 r-xp 00000000 08:01 22222 /usr/lib/aarch64-linux-gnu/libssl.so.3
      7f8c0000-7f8d0000 r--p 00000000 08:01 33333 /usr/lib/aarch64-linux-gnu/libc.so.6
      7f8d0000-7f900000 r-xp 00010000 08:01 33333 /usr/lib/aarch64-linux-gnu/libc.so.6 (deleted)
      """

      assert {:ok, "/usr/lib/aarch64-linux-gnu/libssl.so.3"} =
               Target.parse_proc_maps_library(sample_maps, "libssl.so")

      assert {:ok, "/usr/lib/aarch64-linux-gnu/libc.so.6"} =
               Target.parse_proc_maps_library(sample_maps, "libc.so.6")

      assert :not_found == Target.parse_proc_maps_library(sample_maps, "libmissing.so")

      assert {:error, {:library_not_found, 42, "libmissing.so"}} =
               Target.find_process_library(42, "libmissing.so",
                 read_file: fn "/proc/42/maps" -> {:ok, sample_maps} end
               )
    end
  end

  describe "Link.supports_atomic_update?/1 and Server.resolve_swap_mode/3" do
    test "only atomic-updatable link types support :atomic hot-swap" do
      for lt <- [:xdp, :tcx, :cgroup, :netkit, :netns, :sockmap] do
        assert Link.supports_atomic_update?(lt)
        assert {:ok, :atomic} = Server.resolve_swap_mode(:atomic, lt, {:xdp, "lo"})
        assert {:ok, :atomic} = Server.resolve_swap_mode(:auto, lt, {:xdp, "lo"})
      end

      for lt <- [:tracing, :perf_event, :raw_tracepoint, :kprobe_multi, :uprobe_multi, :iter] do
        refute Link.supports_atomic_update?(lt)

        assert {:error, {:atomic_update_unsupported, ^lt, hint}} =
                 Server.resolve_swap_mode(:atomic, lt, {:kprobe, "do_sys_openat2"})

        assert hint =~ "swap_strategy: :overlap"

        assert {:ok, :overlap} =
                 Server.resolve_swap_mode(:overlap, lt, {:kprobe, "do_sys_openat2"})

        assert {:ok, :replace} =
                 Server.resolve_swap_mode(:replace, lt, {:kprobe, "do_sys_openat2"})

        assert {:ok, :overlap} = Server.resolve_swap_mode(:auto, lt, {:kprobe, "do_sys_openat2"})
      end

      assert {:ok, :replace} =
               Server.resolve_swap_mode(:auto, :tracing, {:freplace, 7, "target_fn"})

      assert {:error, {:invalid_swap_strategy, :bogus}} =
               Server.resolve_swap_mode(:bogus, :xdp, {:xdp, "lo"})
    end
  end

  describe "Probe capability checks for new program and map types" do
    test "evaluates kprobe, fentry, lsm, raw_tracepoint, ext, prog_array, and stack_trace" do
      full_caps = %{
        platform: :linux,
        supported: true,
        kernel_release: "6.18.0-generic",
        kernel_version: {6, 18, 0},
        btf_available: true,
        jit_enabled: true,
        lsm_bpf: true,
        euid: 0,
        cap_bpf: true,
        cap_perfmon: true,
        cap_sys_admin: true,
        cap_net_admin: true,
        rlimit_memlock: %{soft: :infinity, hard: :infinity},
        progs: %{
          kprobe: true,
          tracing: true,
          lsm: true,
          raw_tracepoint: true,
          ext: true
        },
        maps: %{
          prog_array: true,
          stack_trace: true
        },
        links: %{}
      }

      for feat <- [
            :kprobe,
            :uprobe,
            :fentry,
            :fexit,
            :fmod_ret,
            :iter,
            :lsm,
            :raw_tracepoint,
            :freplace,
            :prog_array,
            :stack_trace
          ] do
        assert :ok = Probe.check_requirement(full_caps, feat)
      end

      no_lsm = put_in(full_caps, [:progs, :lsm], false)
      assert {:error, msg} = Probe.check_requirement(no_lsm, :lsm)
      assert msg =~ "lsm="
    end
  end

  describe "Map reversed-FQDN LPM domain key codecs" do
    test "encodes and decodes exact and wildcard domains per RFC 1035" do
      exact_bin = BpfMap.lpm_domain_key("EvIl.ExAmPlE.CoM.")
      assert byte_size(exact_bin) == 260
      <<prefix::little-32, data::binary-size(256)>> = exact_bin
      assert prefix == (byte_size("evil.example.com") + 1) * 8
      assert binary_part(data, 0, 17) == "moc.elpmaxe.live" <> <<0>>
      assert {:ok, "evil.example.com"} = BpfMap.decode_lpm_domain_key(exact_bin)

      wild_bin = BpfMap.lpm_domain_key("*.Blocked.ORG")
      assert byte_size(wild_bin) == 260
      <<w_prefix::little-32, w_data::binary-size(256)>> = wild_bin
      assert w_prefix == byte_size("gro.dekcolb.") * 8
      assert binary_part(w_data, 0, 12) == "gro.dekcolb."
      assert {:ok, "*.blocked.org"} = BpfMap.decode_lpm_domain_key(wild_bin)

      assert {:error, :empty_domain} = BpfMap.encode_lpm_domain_key("")
      assert {:error, :invalid_wildcard_position} = BpfMap.encode_lpm_domain_key("*.")

      assert {:error, :invalid_wildcard_position} =
               BpfMap.encode_lpm_domain_key("a.*.example.com")

      assert {:error, {:domain_too_long, 254, 253}} =
               BpfMap.encode_lpm_domain_key(String.duplicate("a", 254))

      assert {:error, :invalid_domain_character} = BpfMap.encode_lpm_domain_key("bad host.com")
    end
  end

  describe "@behaviour Refract.Compiler and allowlist DSL" do
    defmodule PassthroughCompiler do
      @behaviour Refract.Compiler

      @impl true
      def compile_ir(ir_module, opts) do
        with {:ok, res} <- Refract.Compiler.Pure.compile_ir(ir_module, opts) do
          {:ok, Map.put(res, :custom_tag, :ok)}
        end
      end
    end

    defmodule CustomCompilerPolicy do
      use Refract, compiler: Refract.LibbpfTargetsAndSwapTest.PassthroughCompiler

      allowlist :allowed_domains, type: :lpm_domain, max_entries: 128

      tcx :egress, direction: :egress do
        plug Refract.Plugs.TLSSNI, domains: :allowed_domains, mode: :allowlist
        default :pass
      end
    end

    test "invokes custom Refract.Compiler module and compiles allowlist/2" do
      assert CustomCompilerPolicy.__refract__(:compiler) == PassthroughCompiler
      assert CustomCompilerPolicy.__refract__(:meta).compiler == PassthroughCompiler
      assert <<0x7F, "ELF", _::binary>> = CustomCompilerPolicy.__refract__(:elf)

      allowed_map =
        Enum.find(CustomCompilerPolicy.__refract__(:maps), &(&1.name == "allowed_domains"))

      assert allowed_map.kind == :lpm_trie
      assert allowed_map.key_size == 260
      assert allowed_map.key_type == {:lpm_bytes, 256}
      assert allowed_map.map_flags == 1
      assert allowed_map.meta.role == :allowlist
    end
  end
end
