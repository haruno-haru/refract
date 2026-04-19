# Refract (`:refract`)

[![Hex.pm](https://img.shields.io/hexpm/v/refract.svg?style=flat&color=blue)](https://hex.pm/packages/refract)

Pure-Elixir eBPF compiler, fused `Plug` pipeline DSL, and OTP-managed runtime with zero `clang` or LLVM dependencies.

## Mental Model: Blueprint -> Attach -> Auto-Detach

1. **Blueprint != Active**: Defining `defmodule MyPolicy do use Refract ... end` compiles eBPF bytecode into `.beam` with zero kernel mutations. Policies declare rules and maps; runtime targets live outside the module.
2. **Explicit Activation**: Attach the same policy module to an interface (`{:xdp, "eth0"}`, `{:tcx, "eth0", :egress}`), a Linux cgroup v2 app/service (`{:cgroup, path}`, `{:systemd, "app.service"}`, `{:pid, os_pid}`), a list of targets (`Refract.attach([...])`), or directly inside an OTP `Supervisor`.
3. **Automatic Teardown**: Calling `Refract.detach(handle)` or exiting the owning process/supervisor automatically detaches every unpinned kernel `bpf_link` cleanly (unless explicitly persisted via `pin_dir:`).

## Example 1: App-Scoped `cgroup` Policy with `scope ports:`

Scope outbound rules to specific ports inside a `cgroup :egress` policy so traffic on other ports (for example SSH on 22 or metrics on 9090) skips the blocklist untouched, and other applications on the host are unaffected:

```elixir
defmodule MyApp.EgressPolicy do
  use Refract

  counter   :blocked
  blocklist :bad_cidrs, type: :lpm_ipv4, max_entries: 1024
  stream    :alerts, ringbuf_kb: 256

  cgroup :egress, direction: :egress do
    plug Refract.Plugs.DropInvalid

    scope ports: [80, 443] do
      drop ipv4(dst_in: :bad_cidrs), count: :blocked, emit: :alerts
    end

    default :pass
  end
end
```

Test immediately on macOS (`:sim`) or verify 100% parity against real Linux `BPF_PROG_TEST_RUN` (`:both`):

```elixir
# Blocked HTTPS destination inside scoped ports [80, 443]
res =
  Refract.Test.run!(
    MyApp.EgressPolicy,
    :egress,
    Refract.Packet.tcp(dst: "198.51.100.2", dport: 443),
    maps: %{bad_cidrs: ["198.51.100.0/24"]}
  )

res.action
#=> :drop

# Same destination IP on port 22 (outside scope ports: [80, 443]) passes untouched
ssh =
  Refract.Test.run!(
    MyApp.EgressPolicy,
    :egress,
    Refract.Packet.tcp(dst: "198.51.100.2", dport: 22),
    maps: %{bad_cidrs: ["198.51.100.0/24"]}
  )

ssh.action
#=> :pass
```

## Example 2: Attach to One App, Multiple Targets, or an OTP `Supervisor`

Policy modules implement standard OTP `child_spec/1` and `start_link/1` with deterministic per-target IDs, so multiple instances coexist cleanly in one `Supervisor`:

```elixir
# 1. Attach to a single app via cgroup path, systemd unit, or OS PID
{:ok, srv} = Refract.attach(MyApp.EgressPolicy, {:systemd, "payments.service"})
:ok = Refract.detach(srv)

# 2. Apply one policy across multiple services (starts a Refract.Supervisor)
{:ok, sup} =
  Refract.attach(MyApp.EgressPolicy, [
    {:systemd, "payments.service"},
    {:systemd, "checkout.service"}
  ])

:ok = Refract.detach(sup)

# 3. Supervise a heterogeneous list of NIC, cgroup, and tracepoint policies
{:ok, sup} =
  Refract.attach([
    {MyEdge.Gateway, targets: [ingress: {:xdp, "eth0"}, egress: {:tcx, "eth0", :egress}]},
    {MyApp.EgressPolicy, {:cgroup, "/sys/fs/cgroup/my_app"}},
    {MyAudit.Syscalls, {:tracepoint, "raw_syscalls", "sys_enter"}, pids: [app_os_pid]}
  ])

# Stops all supervised workers in reverse order and detaches all unpinned links
:ok = Refract.detach(sup)

# 4. Drop straight into your Phoenix/OTP Application supervision tree
children = [
  {MyApp.EgressPolicy, target: {:systemd, "payments.service"}},
  {MyApp.EgressPolicy, target: {:systemd, "checkout.service"}}
]

Supervisor.start_link(children, strategy: :one_for_one)
```

## Example 3: Multi-Hook NIC Policy, Atomic Hot-Swap, and Live Zero-Downtime Debug

One module can declare shared maps across `xdp`, `tcx`, `cgroup`, and `trace` hooks compiled into a single ELF64 + BTF object:

```elixir
defmodule MyEdge.Gateway do
  use Refract

  counter   :blocked_dns
  blocklist :bad_cidrs, type: :lpm_ipv4, max_entries: 1024
  stream    :alerts, ringbuf_kb: 256

  xdp :ingress do
    plug Refract.Plugs.DropInvalid
    drop ipv4(src_in: :bad_cidrs), count: :blocked_dns
    drop udp(dport: 53), count: :blocked_dns, emit: :alerts
    pass tcp(dport: 443)
    default :pass
  end

  tcx :egress, direction: :egress do
    drop tcp(dport: 25)
    default :pass
  end
end

# Attach both hooks sharing one kernel Object + maps
{:ok, srv} =
  Refract.attach(
    MyEdge.Gateway,
    [ingress: {:xdp, "eth0"}, egress: {:tcx, "eth0", :egress}],
    ringbuf_map: "alerts",
    on_event: fn raw_bin ->
      IO.inspect(Refract.Packet.decode_event(raw_bin), label: "alert")
    end
  )

# Atomically hot-swap to a new version (same link_id, live maps reused)
{:ok, _swap_meta} = Refract.hot_swap(srv, MyEdge.GatewayV2)

# Live zero-downtime per-plug tracing in IEx, then revert cleanly
{:ok, _} = Refract.debug(srv, sample: 100)
{:ok, _} = Refract.undebug(srv)

# Immediately detaches every unpinned kernel link
:ok = Refract.detach(srv)
```

## Example 4: Dynamic Plug Pipeline at Runtime

Compose, disassemble, and hot-swap new pipelines in microseconds at runtime without `clang`:

```elixir
{:ok, compiled} =
  Refract.compile_pipeline(
    [
      Refract.Plugs.DropInvalid,
      {Refract.Plugs.DropUDP, ports: [53, 1900, 11211], count: :blocked_udp},
      {Refract.Plugs.CountPackets, counter: :passed_pkts}
    ],
    hook: :xdp,
    default: :pass
  )

IO.puts(Refract.disasm(compiled.elf, source_map: compiled.source_map))
{:ok, _} = Refract.hot_swap(srv, compiled)
```

## Installation

Add `:refract` to your list of dependencies in `mix.exs`:

```elixir
def deps do
  [
    {:refract, "~> 0.1.0"}
  ]
end
```

`:refract` contains no `clang` code. If you also want to compile raw C CO-RE eBPF programs (`{:c, source}` or `Refract.compile_c/2`), add the optional companion [`:refract_c`](../refract_c/README.md) package to your dependencies; `:refract` discovers it automatically at runtime.

## Features

- **Unified Multi-Hook DSL & Fused `Refract.Plug` Compiler (`use Refract`)**: Compiles `xdp`, `tcx`, `cgroup` (`cgroup_skb/ingress`, `cgroup_skb/egress`), and `trace` hooks (with `scope ports:` blocks and tracepoint `pids:` filtering) into one `bpfel` ELF64 + BTF object with shared bounds-check fusion, 512-byte stack validation, and hidden `ringbuf_drops` counters.
- **Policy-vs-Target Separation & OTP Supervision (`Refract.Target`, `Refract.Supervisor`, `Refract.Server`)**: Generated OTP `child_spec/1` and `start_link/1`, ergonomic target resolution (`:xdp`, `:tcx`, `:cgroup`, `:systemd`, `:pid`, `:tracepoint`), list-based `Refract.attach/1,2,3`, and automatic kernel link teardown via `Refract.detach/1` or process exit.
- **Dual-Mode Testing & Diagnostics (`Refract.Sim`, `Refract.Test`, `Refract.Diagnostics`, `Refract.Disasm`)**: Pure-Elixir simulation on macOS/Linux, real Linux `BPF_PROG_TEST_RUN` parity checks, source-mapped kernel verifier diagnostics, and bytecode disassembly.
- **Schema Codecs & Live Map Migration (`Refract.Schema`, `Refract.Migration`)**: Zero-padding packed binary codecs with automatic network endianness and transactional hot-swap map migration.
- **Managed Atomic Runtime (`Refract.RingBuf`, `Refract.Link`, `Refract.Map`)**: C11 `libbpf` NIF with `BPF_LINK_UPDATE` hot-swap, safe XDP `exclusive` attach, TCX chain ordering, cgroup v2 link attach, `/sys/fs/bpf` pinning with zero-drop crash takeover, and bounded/packed `enif_select` ring buffers.

## Module Layout

```text
Refract                     Top-level facade (use Refract, attach/1..3, detach/1..2, hot_swap, debug/undebug, probe, test_run)
|-- Refract.DSL             Compile-time use Refract macro DSL, scope blocks, AOT ELF embedding, OTP child_spec/1
|-- Refract.Target          Ergonomic target resolution (:xdp, :tcx, :cgroup, :systemd, :pid, :tracepoint)
|-- Refract.Supervisor      Standard OTP Supervisor for multi-policy and multi-target trees
|-- Refract.IR              Multi-program IR, header fusion analysis, stack & budget safety checks
|-- Refract.Plug            Fused compile-time plug behaviour and built-in Refract.Plugs.*
|-- Refract.Compiler.Pure   Zero-clang Elixir eBPF ISA v3 + ELF64 + .BTF + .BTF.ext compiler
|-- Refract.Schema          Packed binary codecs, network endianness, and map layout fingerprints
|-- Refract.Migration       Transactional hot-swap map migration planner and executor
|-- Refract.Sim             Pure-Elixir macOS/Linux IR simulator
|-- Refract.Test            Dual-mode Sim + Linux BPF_PROG_TEST_RUN harness
|-- Refract.TestRun         Direct Linux BPF_PROG_TEST_RUN wrapper
|-- Refract.Packet          Ethernet/IPv4/UDP/TCP packet builders, CIDR/LPM keys, event codecs
|-- Refract.Probe           Kernel version, BTF/JIT, privilege, and feature probing
|-- Refract.Diagnostics     Source-mapped Linux verifier error formatter
|-- Refract.Disasm          eBPF ISA v3 disassembler
|-- Refract.Server          OTP GenServer for multi-hook lifecycle, ringbuf, migration, and live debug
|-- Refract.Map             Map CRUD, per-CPU lookup/sum/update, LPM CIDR helpers, dump/fill_ratio, pinning
|-- Refract.Link            Safe XDP/TCX/cgroup/tracepoint attach, chain ordering, update_program, pinning
|-- Refract.RingBuf         Bounded/packed enif_select ring buffer consumer and decoder
|-- Refract.Telemetry       Runtime stats toggle, prog_info, prog_dump, and kernel ID listing
`-- Refract.Native          Private NIF bindings to priv/refract_nif.so (c_src/refract_nif.c)
```

## Requirements

- Elixir >= 1.17, Erlang/OTP >= 27
- On Linux (to build `priv/refract_nif.so` and run against the kernel): kernel >= 5.10 (6.6+ for TCX), `libbpf` >= 1.4 (`libbpf-dev`), `libelf-dev`, `zlib1g-dev`, C11 compiler (`cc`)
- On macOS: `mix compile` and `mix test` skip the Linux NIF build automatically and run the pure-Elixir compiler, simulator, and unit tests natively.

## Building and Testing

```sh
mix compile --warnings-as-errors
mix test
```
