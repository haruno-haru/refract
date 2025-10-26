defmodule Refract.ProbeTest do
  use ExUnit.Case, async: true

  alias Refract.Probe

  defp full_linux_caps(overrides \\ %{}) do
    base = %{
      platform: :linux,
      supported: true,
      kernel_release: "6.18.0-generic",
      kernel_version: {6, 18, 0},
      btf_available: true,
      jit_enabled: true,
      euid: 0,
      cap_eff: 0x000001FFFFFFFFFF,
      cap_bpf: true,
      cap_net_admin: true,
      cap_perfmon: true,
      cap_sys_admin: true,
      rlimit_memlock: %{soft: :infinity, hard: :infinity},
      bpf_token_supported: true,
      maps: %{
        array: true,
        hash: true,
        lru_hash: true,
        percpu_array: true,
        percpu_hash: true,
        lpm_trie: true,
        ringbuf: true
      },
      progs: %{
        xdp: true,
        sched_cls: true,
        tracepoint: true
      },
      links: %{
        xdp_link: true,
        tcx: true,
        link_update: true,
        lookup_batch: true,
        enable_stats: true
      }
    }

    Map.merge(base, overrides)
  end

  test "capabilities/0 returns a structured map on the current host without crashing" do
    assert {:ok, caps} = Probe.capabilities()
    assert is_map(caps)
    assert is_atom(caps.platform)
    assert is_boolean(caps.supported)
    assert is_binary(caps.kernel_release)
    assert {maj, min, pat} = caps.kernel_version
    assert is_integer(maj) and is_integer(min) and is_integer(pat)
    assert is_map(caps.maps)
    assert is_map(caps.progs)
    assert is_map(caps.links)

    case :os.type() do
      {:unix, :linux} ->
        assert caps.platform == :linux
        assert caps.supported == true
        assert is_integer(caps.euid)

      {_family, platform} ->
        assert caps.platform == platform
        assert caps.supported == false
        assert caps.btf_available == false
        assert caps.maps.ringbuf == false
        assert caps.links.tcx == false
    end
  end

  test "parse_kernel_release/1 parses standard, distribution, rc, and two-part releases" do
    assert {:ok, {6, 18, 57}} = Probe.parse_kernel_release("6.18.57-current-rockchip64")
    assert {:ok, {5, 15, 0}} = Probe.parse_kernel_release("5.15.0-101-generic")
    assert {:ok, {6, 6, 0}} = Probe.parse_kernel_release("6.6")
    assert {:ok, {6, 9, 0}} = Probe.parse_kernel_release("6.9.0+deb13-arm64")
    assert {:ok, {6, 12, 0}} = Probe.parse_kernel_release("6.12.0-rc1")
    assert {:ok, {6, 6, 0}} = Probe.parse_kernel_release("6.6-arch1")
  end

  test "parse_kernel_release/1 rejects malformed release strings" do
    for bad <- ["", "6", "6.", "6.18.", "v6.18.0", "-1.2.3", " 6.6.0", "abc", nil, 618] do
      assert {:error, :invalid_kernel_release} = Probe.parse_kernel_release(bad)
    end
  end

  test "parse_cap_eff/1 decodes raw hex masks and /proc/self/status excerpts" do
    assert {:ok, zero} = Probe.parse_cap_eff("0000000000000000")
    assert zero.raw == 0
    refute zero.cap_net_admin
    refute zero.cap_sys_admin
    refute zero.cap_perfmon
    refute zero.cap_bpf

    # CAP_BPF (bit 39 = 0x80_0000_0000) | CAP_NET_ADMIN (bit 12 = 0x1000)
    assert {:ok, ambient} = Probe.parse_cap_eff("0000008000001000")
    assert ambient.raw == 0x8000001000
    assert ambient.cap_bpf
    assert ambient.cap_net_admin
    refute ambient.cap_perfmon
    refute ambient.cap_sys_admin

    # CAP_PERFMON (bit 38 = 0x40_0000_0000) | CAP_SYS_ADMIN (bit 21 = 0x20_0000)
    assert {:ok, trace_caps} = Probe.parse_cap_eff("0x4000200000")
    assert trace_caps.cap_perfmon
    assert trace_caps.cap_sys_admin
    refute trace_caps.cap_bpf
    refute trace_caps.cap_net_admin

    proc_status = """
    Name:\tbeam.smp
    Uid:\t1000\t1000\t1000\t1000
    CapInh:\t0000000000000000
    CapPrm:\t000000c000001000
    CapEff:\t000000c000001000
    CapBnd:\t000001ffffffffff
    """

    assert {:ok, parsed} = Probe.parse_cap_eff(proc_status)
    assert parsed.cap_bpf
    assert parsed.cap_perfmon
    assert parsed.cap_net_admin
    refute parsed.cap_sys_admin
  end

  test "parse_cap_eff/1 rejects invalid hex or missing CapEff lines" do
    for bad <- ["", "zzzz", "CapEff:\t", "Name:\tbeam\nUid:\t0\n", "0x123g", nil, 42] do
      assert {:error, :invalid_cap_eff} = Probe.parse_cap_eff(bad)
    end
  end

  test "check_requirement/2 passes all features on capable Linux 6.18 host" do
    caps = full_linux_caps()

    for feature <- [
          :xdp,
          :tcx,
          :tracepoint,
          :ringbuf,
          :lpm_trie,
          :lru_hash,
          :percpu_array,
          :percpu_hash,
          :array,
          :hash,
          :link_update,
          :lookup_batch,
          :enable_stats,
          :bpf_token,
          :btf,
          :jit,
          :memlock,
          :privileges,
          :bpf
        ] do
      assert :ok = Probe.check_requirement(caps, feature)
      assert Probe.format_diagnostic(caps, feature) == "#{feature}: supported"
    end
  end

  test "check_requirement/2 and format_diagnostic/2 report actionable diagnostics" do
    # Non-Linux host (macOS)
    darwin_caps = %{platform: :darwin, supported: false, kernel_version: {26, 0, 0}}
    assert {:error, msg} = Probe.check_requirement(darwin_caps, :xdp)
    assert msg =~ "requires Linux"
    assert msg =~ ":darwin"
    assert msg =~ "Refract.Sim"
    assert Probe.format_diagnostic(darwin_caps, :xdp) == msg

    # Kernel < 6.6 for TCX
    old_tcx =
      full_linux_caps(%{
        kernel_release: "5.15.0-generic",
        kernel_version: {5, 15, 0},
        bpf_token_supported: false,
        links: %{
          xdp_link: true,
          tcx: false,
          link_update: true,
          lookup_batch: true,
          enable_stats: true
        }
      })

    assert :ok = Probe.check_requirement(old_tcx, :xdp)
    assert {:error, tcx_msg} = Probe.check_requirement(old_tcx, :tcx)
    assert tcx_msg =~ "tcx requires Linux >= 6.6 (detected 5.15.0)"
    assert tcx_msg =~ "use :xdp or upgrade kernel"

    assert {:error, tok_msg} = Probe.check_requirement(old_tcx, :bpf_token)
    assert tok_msg =~ "bpf_token requires Linux >= 6.9 (detected 5.15.0)"

    # Missing ambient capabilities
    unpriv =
      full_linux_caps(%{
        euid: 1000,
        cap_eff: 0,
        cap_bpf: false,
        cap_net_admin: false,
        cap_perfmon: false,
        cap_sys_admin: false
      })

    assert {:error, xdp_priv} = Probe.check_requirement(unpriv, :xdp)
    assert xdp_priv =~ "missing CAP_BPF/CAP_NET_ADMIN"
    assert xdp_priv =~ "ambient caps or root"

    assert {:error, tp_priv} = Probe.check_requirement(unpriv, :tracepoint)
    assert tp_priv =~ "missing CAP_BPF/CAP_PERFMON"

    # Non-root with exact ambient CAP_BPF + CAP_NET_ADMIN succeeds for XDP and TCX
    ambient_net =
      full_linux_caps(%{
        euid: 1000,
        cap_bpf: true,
        cap_net_admin: true,
        cap_perfmon: false,
        cap_sys_admin: false
      })

    assert :ok = Probe.check_requirement(ambient_net, :xdp)
    assert :ok = Probe.check_requirement(ambient_net, :tcx)
    assert {:error, _} = Probe.check_requirement(ambient_net, :tracepoint)

    # Low RLIMIT_MEMLOCK on Linux < 5.11 fails, but >= 5.11 passes (memcg accounting)
    old_low_memlock =
      full_linux_caps(%{
        kernel_version: {5, 10, 0},
        rlimit_memlock: %{soft: 65_536, hard: 65_536}
      })

    assert {:error, ml_msg} = Probe.check_requirement(old_low_memlock, :memlock)
    assert ml_msg =~ "RLIMIT_MEMLOCK too low on Linux < 5.11"
    assert {:error, xdp_ml} = Probe.check_requirement(old_low_memlock, :xdp)
    assert xdp_ml =~ "RLIMIT_MEMLOCK too low on Linux < 5.11"

    new_low_memlock =
      full_linux_caps(%{
        kernel_version: {5, 11, 0},
        rlimit_memlock: %{soft: 65_536, hard: 65_536}
      })

    assert :ok = Probe.check_requirement(new_low_memlock, :memlock)
    assert :ok = Probe.check_requirement(new_low_memlock, :xdp)

    # BTF and JIT diagnostics
    no_btf_jit = full_linux_caps(%{btf_available: false, jit_enabled: false})
    assert {:error, btf_msg} = Probe.check_requirement(no_btf_jit, :btf)
    assert btf_msg =~ "CONFIG_DEBUG_INFO_BTF"
    assert {:error, jit_msg} = Probe.check_requirement(no_btf_jit, :jit)
    assert jit_msg =~ "bpf_jit_enable"

    # Unknown feature
    assert {:error, unk_msg} = Probe.check_requirement(full_linux_caps(), :nonexistent_feature)
    assert unk_msg =~ "unknown feature"
  end
end
