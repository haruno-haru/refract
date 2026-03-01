# Refract (`:refract`)

[![Hex.pm](https://img.shields.io/hexpm/v/refract.svg?style=flat&color=blue)](https://hex.pm/packages/refract)

Pure-Elixir eBPF compiler, fused `Plug` pipeline DSL, and OTP-managed runtime with zero `clang` or LLVM dependencies.

## Example 1: Define a Multi-Hook Filter and Test on macOS or Linux

One Elixir module compiles AOT into a single little-endian `bpfel` ELF64 + BTF object embedded in `.beam` at `mix compile` time (works natively on macOS and Linux, zero `clang`):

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
```

Run `ExUnit` tests immediately on macOS with step-by-step per-plug traces, or run `:both` on Linux to verify 100% parity against the real kernel via `BPF_PROG_TEST_RUN`:

```elixir
# 1. Drop DNS UDP/53 and inspect which plug halted the packet
pkt = Refract.Packet.udp(src: "203.0.113.9", dport: 53)
res = Refract.Test.run!(MyEdge.Gateway, :ingress, pkt)

res.action
#=> :drop

res.trace
#=> [
#=>   {Refract.Plugs.DropInvalid, :cont},
#=>   {Refract.Plugs.Blocklist, :cont},
#=>   {Refract.Plugs.DropUDP, {:halt, :drop}}
#=> ]

# 2. Match a CIDR entry in the LPM trie blocklist
cidr_pkt = Refract.Packet.tcp(src: "10.99.1.2", dport: 443)

res =
  Refract.Test.run!(MyEdge.Gateway, :ingress, cidr_pkt,
    maps: %{bad_cidrs: ["10.99.0.0/16"]}
  )

res.action
#=> :drop

# 3. On Linux, verify simulator parity against real kernel BPF_PROG_TEST_RUN
{:ok, both} = Refract.Test.run(MyEdge.Gateway, :ingress, pkt, mode: :both)
both.parity
#=> true
```

## Example 2: Attach Live on Linux, Hot-Swap Rules, and Debug with Zero Downtime

```elixir
# Check Linux kernel version, BTF, JIT, privileges, and map/link support
{:ok, caps} = Refract.probe()

# Attach both XDP ingress and TCX egress sharing one kernel Object + maps
{:ok, srv} =
  Refract.attach(
    MyEdge.Gateway,
    [ingress: {:xdp, "eth0"}, egress: {:tcx, "eth0", :egress}],
    ringbuf_map: "alerts",
    on_event: fn raw_bin ->
      IO.inspect(Refract.Packet.decode_event(raw_bin), label: "alert")
    end
  )

# Inspect live status (links, program info, non-silent ringbuf_drops)
{:ok, info} = Refract.status(srv)

# Dynamically toggle BPF_STATS_RUN_TIME only when profiling (off by default)
:ok = Refract.enable_stats(srv)
{:ok, profiled} = Refract.status(srv)
:ok = Refract.disable_stats(srv)

# Atomically hot-swap to a new version (same link_id, live maps reused)
{:ok, swap_meta} = Refract.hot_swap(srv, MyEdge.GatewayV2)

# Live zero-downtime per-plug tracing in IEx, then revert cleanly
{:ok, _} =
  Refract.debug(srv,
    sample: 100,
    on_event: fn trace -> IO.inspect(trace, label: "plug_trace") end
  )

{:ok, _} = Refract.undebug(srv)
```

## Example 3: Build and Hot-Swap a Dynamic Plug Pipeline at Runtime

Compose and compile new XDP rules in microseconds at runtime without `clang` or redeploying:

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

# Disassemble generated eBPF ISA v3 bytecode directly in IEx
IO.puts(Refract.disasm(compiled.elf, source_map: compiled.source_map))

# Hot-swap straight onto a running server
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

- **Unified Multi-Hook DSL & Fused `Refract.Plug` Compiler (`use Refract`)**: Compiles `xdp`, `tcx`, and `trace` hooks sharing maps into one `bpfel` ELF64 + BTF object with shared Eth/IPv4/L4 bounds-check deduplication, 512-byte stack validation, and hidden `ringbuf_drops` `PERCPU_ARRAY` counters on every `stream`.
- **Dual-Mode Testing & Diagnostics (`Refract.Sim`, `Refract.Test`, `Refract.Diagnostics`, `Refract.Disasm`)**: Pure-Elixir simulation on macOS/Linux, real Linux `BPF_PROG_TEST_RUN` parity checks, source-mapped kernel verifier diagnostics, and bytecode disassembly.
- **Schema Codecs & Live Map Migration (`Refract.Schema`, `Refract.Migration`)**: Zero-padding packed binary codecs with automatic network endianness (`be16`, `be32`, `ipv4`, `ipv6`, `mac`, `lpm_ipv4`) and transactional hot-swap map migration (`bpf_map__reuse_fd` for unchanged maps, batched copy + delta reconciliation for resized or evolved maps).
- **Managed Atomic Runtime (`Refract.Server`, `Refract.RingBuf`, `Refract.Link`, `Refract.Map`)**: C11 `libbpf` NIF with `BPF_LINK_UPDATE` hot-swap, safe XDP `exclusive` attach and TCX chain ordering, `/sys/fs/bpf` pinning with zero-drop crash takeover, bounded/packed `enif_select` ring buffers, and `PERCPU`/`LPM_TRIE`/`LRU_HASH` maps.

## Module Layout

```text
Refract                     Top-level facade (use Refract, attach, hot_swap, debug/undebug, probe, test_run, prog_dump)
|-- Refract.DSL             Compile-time use Refract macro DSL and AOT ELF embedding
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
|-- Refract.Link            Safe XDP/TCX/tracepoint attach, chain ordering, update_program, pinning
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
