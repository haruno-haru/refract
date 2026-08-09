# Refract

[![Hex.pm](https://img.shields.io/hexpm/v/refract.svg?style=flat&color=blue&label=refract)](https://hex.pm/packages/refract)
[![Hex.pm](https://img.shields.io/hexpm/v/refract_c.svg?style=flat&color=blue&label=refract_c)](https://hex.pm/packages/refract_c)

Live-compiled, hot-swappable eBPF compiler, fused `Plug` pipeline DSL, and OTP-managed runtime for Elixir/BEAM.

## What You Can Write

### 1. Pure-Elixir Policy (Zero `clang`, AOT-Embedded on macOS and Linux)

```elixir
defmodule MyEdge.Gateway do
  use Refract

  counter   :blocked
  blocklist :bad_cidrs, type: :lpm_ipv4, max_entries: 1024
  blocklist :bad_domains, type: :lpm_domain, max_entries: 10_000
  stream    :alerts, ringbuf_kb: 256

  xdp :ingress do
    plug Refract.Plugs.DropInvalid
    drop ipv4(src_in: :bad_cidrs), count: :blocked
    drop udp(dport: 53), count: :blocked, emit: :alerts
    pass tcp(dport: 443)
    default :pass
  end

  tcx :egress, direction: :egress do
    plug Refract.Plugs.TLSSNI, domains: :bad_domains, count: :blocked, emit: :alerts
    default :pass
  end

  cgroup :app_egress, direction: :egress do
    scope ports: [80, 443] do
      drop ipv4(dst_in: :bad_cidrs), count: :blocked
    end

    default :pass
  end
end

# Simulate on macOS or verify :both parity against Linux BPF_PROG_TEST_RUN
res = Refract.Test.run!(MyEdge.Gateway, :ingress, Refract.Packet.udp(dport: 53))
res.action
#=> :drop

# Attach to NICs, systemd services, cgroups, or OTP supervisors; auto-detaches on exit
{:ok, sup} =
  Refract.attach([
    {MyEdge.Gateway, targets: [ingress: {:xdp, "eth0"}, egress: {:tcx, "eth0", :egress}]},
    {MyEdge.Gateway, targets: [app_egress: {:systemd, "app.service"}]}
  ])

:ok = Refract.detach(sup)
```

### 2. Hybrid Elixir + Inline C CO-RE (`use RefractC`, `~BPFC`, Typed `global/3`, `TLSSNI`)

```elixir
defmodule MyEdge.HybridPolicy do
  use RefractC,
    include_dirs: ["c_src"],
    includes: ["my_defs.h"],
    defines: [MAX_PORTS: 4],
    link_objects: ["priv/helper.bpf.o"]

  global :target_comm, {:string, 16}, default: "curl"
  global :target_port, :u32, default: 443
  global :watch_ports, {:array, :u16, 4}, default: [80, 443, 8080, 8443]
  global :magic_hdr, {:bytes, 4}, default: <<0xDE, 0xAD, 0xBE, 0xEF>>
  global :debug_mode, :bool, default: false, readonly: false

  blocklist :bad_domains, type: :lpm_domain, max_entries: 10_000
  counter   :dropped

  c_preamble ~BPFC"""
  static __always_inline int is_watched(__u16 port) {
      #pragma unroll
      for (int i = 0; i < MAX_PORTS; i++) {
          if (watch_ports[i] == port) return 1;
      }
      return 0;
  }
  """

  xdp :ingress do
    plug Refract.Plugs.DropInvalid

    plug ~BPFC"""
    if (pkt.l4_ok && (pkt.dport == target_port || is_watched(pkt.dport))) {
        return REFRACT_DROP;
    }
    """

    default :pass
  end

  tcx :egress, direction: :egress do
    plug RefractC.Plugs.TLSSNI,
      domains: :bad_domains,
      max_extensions: 64,
      ipv6: true,
      vlan: true,
      ech_action: :drop,
      split_action: {:tproxy, 15001},
      count: :dropped

    default :pass
  end
end

{:ok, srv} =
  Refract.attach(
    MyEdge.HybridPolicy,
    [ingress: {:xdp, "eth0"}, egress: {:tcx, "eth0", :egress}],
    globals: %{target_port: 8443, target_comm: "nginx", debug_mode: true}
  )

{:ok, true} = Refract.get_global(srv, :debug_mode)
:ok = Refract.put_global(srv, :debug_mode, false)
IO.puts(MyEdge.HybridPolicy.__refract__(:c_source))
```

## Packages

### [`:refract`](refract/README.md)

Pure-Elixir eBPF compiler (`Refract.Compiler.Pure`), fused `Refract.Plug` DSL (`use Refract`), pure-Elixir `Refract.Plugs.TLSSNI`, `Refract.Globals`, `Refract.Schema`, `Refract.Sim`/`Refract.Test`, and C11 `libbpf 1.5` runtime (`XDP`, `TCX`, `cgroup_skb`, `tracepoint`, `kprobe`, `uprobe`, `fentry`/`fexit`, `lsm`, `iter`, `PROG_ARRAY`, atomic hot-swap, `enif_select` ring buffers, OTP `Supervisor`). Zero `clang` or LLVM dependencies.

### [`:refract_c`](refract_c/README.md)

Optional C CO-RE compiler companion (`use RefractC`, `~BPFC"""..."""` with `#line` Elixir mapping, typed `global/3`, `c_preamble`, `include_dirs`/`includes`/`defines`, `link_objects:` for BPF-target `.bpf.o` objects via `bpftool gen object`, cached `vmlinux.h`, and `RefractC.Plugs.TLSSNI` with `bpf_iter_num` 64 extensions, IPv6/VLAN, and optional `tproxy_port`). Auto-discovered by `:refract` when added to `deps`.

## Building and Testing

```sh
# Core pure package (macOS or Linux)
cd refract
mix compile --warnings-as-errors
mix test

# Optional C CO-RE companion package (macOS or Linux)
cd ../refract_c
mix compile --warnings-as-errors
mix test
```
