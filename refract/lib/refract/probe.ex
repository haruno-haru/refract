defmodule Refract.Probe do
  @moduledoc """
  Host kernel capability probing, privilege inspection, and human-readable
  feature diagnostics for Linux eBPF environments.

  On non-Linux hosts (such as macOS), `capabilities/0` returns a clean
  `supported: false` capability map without invoking the Linux NIF.
  """

  import Bitwise

  alias Refract.Native

  @cap_net_admin_bit 12
  @cap_sys_admin_bit 21
  @cap_perfmon_bit 38
  @cap_bpf_bit 39
  @min_memlock_bytes 64 * 1024 * 1024

  @type kernel_version :: {non_neg_integer(), non_neg_integer(), non_neg_integer()}

  @doc """
  Probes the current host's Linux kernel, BPF feature support, process
  capabilities, and `RLIMIT_MEMLOCK`.

  On non-Linux platforms (such as `:darwin`), returns `{:ok, %{platform: ..., supported: false, ...}}`.
  """
  @spec capabilities() :: {:ok, map()} | {:error, term()}
  def capabilities do
    case :os.type() do
      {:unix, :linux} ->
        Native.probe_capabilities()

      {_family, platform} ->
        {:ok, non_linux_capabilities(platform)}
    end
  end

  @doc """
  Parses a Linux `uname -r` kernel release string into `{major, minor, patch}`.

  Examples:
    * `"6.18.57-current-rockchip64"` -> `{:ok, {6, 18, 57}}`
    * `"5.15.0"` -> `{:ok, {5, 15, 0}}`
    * `"6.6"` -> `{:ok, {6, 6, 0}}`
  """
  @spec parse_kernel_release(binary()) ::
          {:ok, kernel_version()} | {:error, :invalid_kernel_release}
  def parse_kernel_release(release) when is_binary(release) do
    case Regex.run(~r/\A(\d+)\.(\d+)(?:\.(\d+))?(?:[^0-9.].*|\z)/, release) do
      [_, maj_s, min_s] ->
        {:ok, {String.to_integer(maj_s), String.to_integer(min_s), 0}}

      [_, maj_s, min_s, ""] ->
        {:ok, {String.to_integer(maj_s), String.to_integer(min_s), 0}}

      [_, maj_s, min_s, pat_s] ->
        {:ok, {String.to_integer(maj_s), String.to_integer(min_s), String.to_integer(pat_s)}}

      _ ->
        {:error, :invalid_kernel_release}
    end
  end

  def parse_kernel_release(_), do: {:error, :invalid_kernel_release}

  @doc """
  Parses a Linux `CapEff` hex bitmask string or full `/proc/self/status` text
  and decodes the BPF-relevant capability flags:

    * `cap_net_admin` (`CAP_NET_ADMIN`, bit 12)
    * `cap_sys_admin` (`CAP_SYS_ADMIN`, bit 21)
    * `cap_perfmon` (`CAP_PERFMON`, bit 38)
    * `cap_bpf` (`CAP_BPF`, bit 39)
  """
  @spec parse_cap_eff(binary()) :: {:ok, map()} | {:error, :invalid_cap_eff}
  def parse_cap_eff(input) when is_binary(input) do
    with {:ok, hex} <- extract_cap_eff_hex(input),
         {raw, ""} <- Integer.parse(hex, 16) do
      {:ok,
       %{
         raw: raw,
         cap_net_admin: (raw &&& 1 <<< @cap_net_admin_bit) != 0,
         cap_sys_admin: (raw &&& 1 <<< @cap_sys_admin_bit) != 0,
         cap_perfmon: (raw &&& 1 <<< @cap_perfmon_bit) != 0,
         cap_bpf: (raw &&& 1 <<< @cap_bpf_bit) != 0
       }}
    else
      _ -> {:error, :invalid_cap_eff}
    end
  end

  def parse_cap_eff(_), do: {:error, :invalid_cap_eff}

  @doc """
  Checks whether a probed capability map satisfies the kernel version, feature,
  privilege, and memory-lock requirements for `feature`.

  Returns `:ok` if supported or `{:error, message}` with an actionable
  remediation string.
  """
  @spec check_requirement(map(), atom()) :: :ok | {:error, String.t()}
  def check_requirement(caps, feature) when is_map(caps) and is_atom(feature) do
    case evaluate_requirement(caps, feature) do
      [] -> :ok
      reasons -> {:error, Enum.join(reasons, "; ")}
    end
  end

  @doc """
  Formats a human-readable diagnostic summary for `feature` against `caps`.

  Returns `"<feature>: supported"` when all requirements pass, or a detailed
  remediation string when one or more checks fail.
  """
  @spec format_diagnostic(map(), atom()) :: String.t()
  def format_diagnostic(caps, feature) when is_map(caps) and is_atom(feature) do
    case check_requirement(caps, feature) do
      :ok -> "#{feature}: supported"
      {:error, msg} -> msg
    end
  end

  @doc """
  Compares two `{major, minor, patch}` kernel version tuples.
  """
  @spec version_at_least?(kernel_version(), kernel_version()) :: boolean()
  def version_at_least?({maj, min, pat}, {req_maj, req_min, req_pat})
      when is_integer(maj) and is_integer(min) and is_integer(pat) and
             is_integer(req_maj) and is_integer(req_min) and is_integer(req_pat) do
    {maj, min, pat} >= {req_maj, req_min, req_pat}
  end

  defp evaluate_requirement(caps, feature) do
    if not linux_supported?(caps) do
      platform = Map.get(caps, :platform, :unknown)

      [
        "#{feature} requires Linux (detected platform #{inspect(platform)}); use Refract.Sim for local testing"
      ]
    else
      evaluate_linux_feature(caps, feature)
    end
  end

  defp evaluate_linux_feature(caps, :tcx) do
    ver = kernel_version(caps)
    ver_str = format_version(ver)

    []
    |> check_cond(
      version_at_least?(ver, {6, 6, 0}),
      "tcx requires Linux >= 6.6 (detected #{ver_str}); use :xdp or upgrade kernel"
    )
    |> check_cond(
      not version_at_least?(ver, {6, 6, 0}) or get_nested_bool(caps, [:links, :tcx], true),
      "tcx link support is unavailable on Linux #{ver_str}; use :xdp or upgrade kernel"
    )
    |> check_cond(
      get_nested_bool(caps, [:progs, :sched_cls], true),
      "sched_cls program type is not supported on Linux #{ver_str}"
    )
    |> check_net_bpf_caps(caps)
    |> check_memlock(caps, ver, ver_str)
  end

  defp evaluate_linux_feature(caps, :xdp) do
    ver = kernel_version(caps)
    ver_str = format_version(ver)

    []
    |> check_cond(
      version_at_least?(ver, {5, 9, 0}),
      "xdp link requires Linux >= 5.9 (detected #{ver_str}); upgrade kernel"
    )
    |> check_cond(
      not version_at_least?(ver, {5, 9, 0}) or get_nested_bool(caps, [:links, :xdp_link], true),
      "xdp link support is unavailable on Linux #{ver_str}"
    )
    |> check_cond(
      get_nested_bool(caps, [:progs, :xdp], true),
      "xdp program type is not supported on Linux #{ver_str}"
    )
    |> check_net_bpf_caps(caps)
    |> check_memlock(caps, ver, ver_str)
  end

  defp evaluate_linux_feature(caps, :tracepoint) do
    ver = kernel_version(caps)
    ver_str = format_version(ver)

    []
    |> check_cond(
      version_at_least?(ver, {4, 7, 0}),
      "tracepoint requires Linux >= 4.7 (detected #{ver_str}); upgrade kernel"
    )
    |> check_cond(
      get_nested_bool(caps, [:progs, :tracepoint], true),
      "tracepoint program type is not supported on Linux #{ver_str}"
    )
    |> check_trace_bpf_caps(caps)
    |> check_memlock(caps, ver, ver_str)
  end

  defp evaluate_linux_feature(caps, feat) when feat in [:cgroup_skb, :cgroup] do
    ver = kernel_version(caps)
    ver_str = format_version(ver)
    has_cgroup_link = get_nested_bool(caps, [:links, :cgroup_link], true)

    []
    |> check_cond(
      version_at_least?(ver, {5, 7, 0}),
      "cgroup bpf_link requires Linux >= 5.7 (detected #{ver_str}); upgrade kernel"
    )
    |> check_cond(
      not version_at_least?(ver, {5, 7, 0}) or has_cgroup_link,
      "cgroup link support is unavailable on Linux #{ver_str}"
    )
    |> check_cond(
      get_nested_bool(caps, [:progs, :cgroup_skb], true),
      "cgroup_skb program type is not supported on Linux #{ver_str}"
    )
    |> check_net_bpf_caps(caps)
    |> check_memlock(caps, ver, ver_str)
  end

  defp evaluate_linux_feature(caps, feat) when feat in [:kprobe, :uprobe] do
    ver = kernel_version(caps)
    ver_str = format_version(ver)

    []
    |> check_cond(
      version_at_least?(ver, {4, 1, 0}),
      "#{feat} requires Linux >= 4.1 (detected #{ver_str}); upgrade kernel"
    )
    |> check_cond(
      get_nested_bool(caps, [:progs, :kprobe], true),
      "kprobe program type is not supported on Linux #{ver_str}"
    )
    |> check_trace_bpf_caps(caps)
    |> check_memlock(caps, ver, ver_str)
  end

  defp evaluate_linux_feature(caps, feat)
       when feat in [:tracing, :fentry, :fexit, :fmod_ret, :iter] do
    ver = kernel_version(caps)
    ver_str = format_version(ver)

    []
    |> check_cond(
      version_at_least?(ver, {5, 5, 0}),
      "#{feat} requires Linux >= 5.5 (detected #{ver_str}); upgrade kernel"
    )
    |> check_cond(
      Map.get(caps, :btf_available, false) == true,
      "#{feat} requires kernel BTF (/sys/kernel/btf/vmlinux not readable)"
    )
    |> check_cond(
      get_nested_bool(caps, [:progs, :tracing], true),
      "tracing program type is not supported on Linux #{ver_str}"
    )
    |> check_trace_bpf_caps(caps)
    |> check_memlock(caps, ver, ver_str)
  end

  defp evaluate_linux_feature(caps, :lsm) do
    ver = kernel_version(caps)
    ver_str = format_version(ver)

    []
    |> check_cond(
      version_at_least?(ver, {5, 7, 0}),
      "lsm requires Linux >= 5.7 (detected #{ver_str}); upgrade kernel"
    )
    |> check_cond(
      Map.get(caps, :btf_available, false) == true,
      "lsm requires kernel BTF (/sys/kernel/btf/vmlinux not readable)"
    )
    |> check_cond(
      get_nested_bool(caps, [:progs, :lsm], false),
      "BPF LSM is not enabled on Linux #{ver_str} (add \"bpf\" to kernel lsm= boot parameter)"
    )
    |> check_base_bpf_caps(caps)
    |> check_memlock(caps, ver, ver_str)
  end

  defp evaluate_linux_feature(caps, :raw_tracepoint) do
    ver = kernel_version(caps)
    ver_str = format_version(ver)

    []
    |> check_cond(
      version_at_least?(ver, {4, 17, 0}),
      "raw_tracepoint requires Linux >= 4.17 (detected #{ver_str}); upgrade kernel"
    )
    |> check_cond(
      get_nested_bool(caps, [:progs, :raw_tracepoint], true),
      "raw_tracepoint program type is not supported on Linux #{ver_str}"
    )
    |> check_trace_bpf_caps(caps)
    |> check_memlock(caps, ver, ver_str)
  end

  defp evaluate_linux_feature(caps, feat) when feat in [:ext, :freplace] do
    ver = kernel_version(caps)
    ver_str = format_version(ver)

    []
    |> check_cond(
      version_at_least?(ver, {5, 6, 0}),
      "#{feat} requires Linux >= 5.6 (detected #{ver_str}); upgrade kernel"
    )
    |> check_cond(
      Map.get(caps, :btf_available, false) == true,
      "#{feat} requires kernel BTF (/sys/kernel/btf/vmlinux not readable)"
    )
    |> check_cond(
      get_nested_bool(caps, [:progs, :ext], true),
      "ext (freplace) program type is not supported on Linux #{ver_str}"
    )
    |> check_base_bpf_caps(caps)
    |> check_memlock(caps, ver, ver_str)
  end

  defp evaluate_linux_feature(caps, map_feature)
       when map_feature in [
              :ringbuf,
              :lpm_trie,
              :lru_hash,
              :percpu_array,
              :percpu_hash,
              :prog_array,
              :stack_trace,
              :array,
              :hash
            ] do
    {req_ver, req_label} = map_min_version(map_feature)
    ver = kernel_version(caps)
    ver_str = format_version(ver)

    []
    |> check_cond(
      version_at_least?(ver, req_ver),
      "#{map_feature} requires Linux >= #{req_label} (detected #{ver_str}); upgrade kernel"
    )
    |> check_cond(
      not version_at_least?(ver, req_ver) or get_nested_bool(caps, [:maps, map_feature], true),
      "#{map_feature} map type is not supported by the running kernel (#{ver_str})"
    )
    |> check_base_bpf_caps(caps)
    |> check_memlock(caps, ver, ver_str)
  end

  defp evaluate_linux_feature(caps, :link_update) do
    ver = kernel_version(caps)
    ver_str = format_version(ver)

    []
    |> check_cond(
      version_at_least?(ver, {5, 7, 0}) and get_nested_bool(caps, [:links, :link_update], true),
      "link_update requires Linux >= 5.7 (detected #{ver_str}); upgrade kernel"
    )
    |> check_base_bpf_caps(caps)
  end

  defp evaluate_linux_feature(caps, :lookup_batch) do
    ver = kernel_version(caps)
    ver_str = format_version(ver)

    []
    |> check_cond(
      version_at_least?(ver, {5, 6, 0}) and get_nested_bool(caps, [:links, :lookup_batch], true),
      "lookup_batch requires Linux >= 5.6 (detected #{ver_str}); upgrade kernel"
    )
    |> check_base_bpf_caps(caps)
  end

  defp evaluate_linux_feature(caps, :enable_stats) do
    ver = kernel_version(caps)
    ver_str = format_version(ver)

    []
    |> check_cond(
      version_at_least?(ver, {5, 8, 0}) and get_nested_bool(caps, [:links, :enable_stats], true),
      "enable_stats requires Linux >= 5.8 (detected #{ver_str}); upgrade kernel"
    )
    |> check_base_bpf_caps(caps)
  end

  defp evaluate_linux_feature(caps, :bpf_token) do
    ver = kernel_version(caps)
    ver_str = format_version(ver)

    []
    |> check_cond(
      version_at_least?(ver, {6, 9, 0}) and Map.get(caps, :bpf_token_supported, true) != false,
      "bpf_token requires Linux >= 6.9 (detected #{ver_str}); upgrade kernel"
    )
  end

  defp evaluate_linux_feature(caps, :btf) do
    []
    |> check_cond(
      Map.get(caps, :btf_available, false) == true,
      "BTF unavailable (/sys/kernel/btf/vmlinux not readable); enable CONFIG_DEBUG_INFO_BTF=y"
    )
  end

  defp evaluate_linux_feature(caps, :jit) do
    []
    |> check_cond(
      Map.get(caps, :jit_enabled, false) == true,
      "eBPF JIT disabled (/proc/sys/net/core/bpf_jit_enable == 0); enable net.core.bpf_jit_enable=1"
    )
  end

  defp evaluate_linux_feature(caps, :memlock) do
    ver = kernel_version(caps)
    check_memlock([], caps, ver, format_version(ver))
  end

  defp evaluate_linux_feature(caps, feat) when feat in [:privileges, :bpf] do
    ver = kernel_version(caps)

    []
    |> check_net_bpf_caps(caps)
    |> check_memlock(caps, ver, format_version(ver))
  end

  defp evaluate_linux_feature(_caps, feature) do
    ["unknown feature #{inspect(feature)}"]
  end

  defp map_min_version(:ringbuf), do: {{5, 8, 0}, "5.8"}
  defp map_min_version(:lpm_trie), do: {{4, 11, 0}, "4.11"}
  defp map_min_version(:lru_hash), do: {{4, 10, 0}, "4.10"}
  defp map_min_version(:percpu_array), do: {{4, 6, 0}, "4.6"}
  defp map_min_version(:percpu_hash), do: {{4, 6, 0}, "4.6"}
  defp map_min_version(:stack_trace), do: {{4, 6, 0}, "4.6"}
  defp map_min_version(:prog_array), do: {{4, 2, 0}, "4.2"}
  defp map_min_version(:array), do: {{3, 19, 0}, "3.19"}
  defp map_min_version(:hash), do: {{3, 19, 0}, "3.19"}

  defp check_base_bpf_caps(acc, caps) do
    has_bpf =
      Map.get(caps, :cap_bpf, false) == true or Map.get(caps, :cap_sys_admin, false) == true

    check_cond(acc, has_bpf, "missing CAP_BPF (or CAP_SYS_ADMIN); run with ambient caps or root")
  end

  defp check_net_bpf_caps(acc, caps) do
    has_bpf =
      Map.get(caps, :cap_bpf, false) == true or Map.get(caps, :cap_sys_admin, false) == true

    has_net = Map.get(caps, :cap_net_admin, false) == true

    check_cond(
      acc,
      has_bpf and has_net,
      "missing CAP_BPF/CAP_NET_ADMIN; run with ambient caps or root"
    )
  end

  defp check_trace_bpf_caps(acc, caps) do
    has_bpf =
      Map.get(caps, :cap_bpf, false) == true or Map.get(caps, :cap_sys_admin, false) == true

    has_perf =
      Map.get(caps, :cap_perfmon, false) == true or Map.get(caps, :cap_sys_admin, false) == true

    check_cond(
      acc,
      has_bpf and has_perf,
      "missing CAP_BPF/CAP_PERFMON; run with ambient caps or root"
    )
  end

  defp check_memlock(acc, caps, ver, ver_str) do
    if version_at_least?(ver, {5, 11, 0}) do
      acc
    else
      case soft_memlock(caps) do
        :infinity ->
          acc

        nil ->
          acc

        bytes when is_integer(bytes) and bytes >= @min_memlock_bytes ->
          acc

        bytes when is_integer(bytes) ->
          acc ++
            [
              "RLIMIT_MEMLOCK too low on Linux < 5.11 (#{bytes} bytes on #{ver_str}); raise ulimit -l to unlimited or >= 64 MiB"
            ]

        _ ->
          acc
      end
    end
  end

  defp soft_memlock(caps) do
    case Map.get(caps, :rlimit_memlock) do
      %{soft: soft} -> soft
      other -> other
    end
  end

  defp check_cond(acc, true, _msg), do: acc
  defp check_cond(acc, false, msg), do: acc ++ [msg]

  defp linux_supported?(caps) do
    Map.get(caps, :platform) == :linux and Map.get(caps, :supported, true) == true
  end

  defp kernel_version(caps) do
    case Map.get(caps, :kernel_version) do
      {maj, min, pat} when is_integer(maj) and is_integer(min) and is_integer(pat) ->
        {maj, min, pat}

      _ ->
        case Map.get(caps, :kernel_release) do
          rel when is_binary(rel) ->
            case parse_kernel_release(rel) do
              {:ok, ver} -> ver
              _ -> {0, 0, 0}
            end

          _ ->
            {0, 0, 0}
        end
    end
  end

  defp format_version({maj, min, pat}), do: "#{maj}.#{min}.#{pat}"

  defp get_nested_bool(caps, path, default) do
    case get_in(caps, path) do
      val when is_boolean(val) -> val
      _ -> default
    end
  end

  defp extract_cap_eff_hex(input) do
    if String.contains?(input, "CapEff:") do
      case Regex.run(~r/(?:^|\n)CapEff:[ \t]*(?:0[xX])?([0-9a-fA-F]+)[ \t]*(?:\r?\n|\z)/, input) do
        [_, hex] -> {:ok, hex}
        _ -> {:error, :invalid_cap_eff}
      end
    else
      trimmed = String.trim(input)

      case Regex.run(~r/\A(?:0[xX])?([0-9a-fA-F]+)\z/, trimmed) do
        [_, hex] -> {:ok, hex}
        _ -> {:error, :invalid_cap_eff}
      end
    end
  end

  defp non_linux_capabilities(platform) do
    ver =
      case :os.version() do
        {maj, min, pat} -> {maj, min, pat}
        _ -> {0, 0, 0}
      end

    %{
      platform: platform,
      supported: false,
      kernel_release: format_version(ver),
      kernel_version: ver,
      btf_available: false,
      jit_enabled: false,
      euid: nil,
      cap_eff: 0,
      cap_bpf: false,
      cap_net_admin: false,
      cap_perfmon: false,
      cap_sys_admin: false,
      rlimit_memlock: %{soft: nil, hard: nil},
      bpf_token_supported: false,
      maps: %{
        array: false,
        hash: false,
        lru_hash: false,
        percpu_array: false,
        percpu_hash: false,
        lpm_trie: false,
        ringbuf: false,
        prog_array: false,
        stack_trace: false
      },
      progs: %{
        xdp: false,
        sched_cls: false,
        cgroup_skb: false,
        tracepoint: false,
        kprobe: false,
        tracing: false,
        lsm: false,
        raw_tracepoint: false,
        ext: false
      },
      links: %{
        xdp_link: false,
        tcx: false,
        cgroup_link: false,
        link_update: false,
        lookup_batch: false,
        enable_stats: false
      }
    }
  end
end
