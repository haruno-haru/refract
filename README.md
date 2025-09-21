# Refract

**Refract** is a zero-dependency Elixir library and `libbpf` C11 NIF for live eBPF compilation, state-preserving atomic `BPF_LINK_UPDATE` hot-swapping, zero-polling `enif_select` ring buffer streaming, and `bpftool`-parity kernel telemetry on Linux.

## Overview

- **Live Dual-Frontend Compilation**:
  - `Refract.Compiler.C`: Compiles CO-RE C directly to ELF64 in memory via Linux `memfd_create` and `clang -O2 -g -target bpf -mcpu=v3 -c -o -`, using a cached `vmlinux.h` dumped once from `/sys/kernel/btf/vmlinux`.
  - `Refract.Compiler.Pure`: Zero-`clang` pure-Elixir eBPF ISA v3 + ELF64 + `.BTF` + `.BTF.ext` compiler supporting BTF-defined maps (including lock-free `BPF_MAP_TYPE_PERCPU_ARRAY`) and `R_BPF_64_64` relocations.
- **Managed Atomic Lifecycle (`Refract.Server`)**:
  - OTP `GenServer` owning RAII `ErlNifResourceType` handles (`refract_object`, `refract_link`, `refract_ringbuf`, `refract_stats`, `refract_memfd`, `refract_pinned_map`) for automatic kernel cleanup on normal shutdown or process crash.
  - Transactional `hot_swap/2..3` reuses live map FDs (`bpf_map__reuse_fd`), loads and verifies the new object on a dirty IO scheduler, swaps the active kernel `bpf_link` atomically (`bpf_link__update_program`), and rolls back cleanly if the verifier rejects the candidate.
  - Optional `/sys/fs/bpf` pinning (`pin_dir`) keeps pinned links and maps live in the kernel across supervisor restarts or process crashes for zero-packet-drop takeover until `unpin_and_stop/1..2`.
- **Bounded & Packed Zero-Polling Ring Buffer Streaming (`Refract.RingBuf`)**:
  - Integrates `ring_buffer__epoll_fd` with BEAM `enif_select` (`ERL_NIF_SELECT_READ` / `ERL_NIF_SELECT_STOP` + `enif_monitor_process`) so kernel samples wake the owning Elixir process with zero polling threads and zero idle wakeups.
  - Bounded `consume/2` (`max_events`) and single-binary `consume_packed/2` (`max_events`, `max_bytes`, plus zero-copy `decode_packed/1` and `fold_packed/3`) yield cooperatively back to the BEAM scheduler when `has_more == true`, preventing scheduler lockup and RSS blowup under overload.
- **Per-CPU Maps & Kernel Telemetry (`Refract.Map`, `Refract.Telemetry`)**:
  - Native `PERCPU_ARRAY` / `PERCPU_HASH` lookups (`lookup_percpu/2..3`), in-C `u64` summation (`lookup_percpu_sum_u64/2..3`), uniform/per-CPU updates (`update_percpu/3..5`), and `num_possible_cpus/0`.
  - `enable_stats: false` by default (avoiding per-packet runtime timing overhead on high-rate XDP paths) with dynamic runtime toggling via `Refract.enable_stats/1` and `Refract.disable_stats/1`, plus `bpf_prog_get_info_by_fd`, `bpf_link_get_info_by_fd`, `bpf_*_get_next_id`, and `bpf_map_lookup_batch`.

## Module Architecture

```text
Refract                     Top-level public facade (compile, attach, hot_swap, status, stats)
|-- Refract.Server          OTP GenServer owning object, link, ringbuf, stats, pins, and hot-swap
|-- Refract.Map             Map CRUD, per-CPU lookup/sum/update, batch lookup, pin/open_pinned, reuse_fd
|-- Refract.Link            XDP, TCX, tracepoint attach, update_program, pin/unpin/open_pinned, destroy
|-- Refract.RingBuf         Bounded/packed enif_select ring buffer open, select, consume, decode/fold
|-- Refract.Telemetry       Runtime stats guard, prog/link info, and kernel ID listing
|-- Refract.Compiler.C      In-memory memfd + clang CO-RE compiler with cached vmlinux.h
|-- Refract.Compiler.Pure   Zero-clang pure-Elixir eBPF ISA v3 + ELF64 + BTF compiler
`-- Refract.Native          Private NIF bindings to priv/refract_nif.so (c_src/refract_nif.c)
```

## Quick Usage

### Compile and Attach a C CO-RE XDP Program with Live RingBuf + Atomic Hot-Swap

```elixir
{:ok, srv} =
  Refract.attach(
    {:c_source, v1_c_source},
    {:xdp, "veth0"},
    program: "xdp_monitor",
    ringbuf_map: "events_rb",
    on_event: fn sample_bin -> IO.inspect(byte_size(sample_bin)) end
  )

{:ok, status} = Refract.status(srv)
{:ok, swap_meta} = Refract.hot_swap(srv, {:c_source, v2_c_source})
```

### Zero-clang Pure-Elixir XDP Packet Counter

```elixir
{:ok, elf, compile_us} =
  Refract.Compiler.Pure.xdp_packet_counter(name: "pure_xdp_cnt", map_name: "pkt_cnt")

{:ok, srv} = Refract.attach(elf, {:xdp, "veth0"}, program: "pure_xdp_cnt")
{:ok, <<packets::little-64>>} = Refract.Server.map_lookup(srv, "pkt_cnt", <<0::little-32>>)
```

## Requirements (Linux)

- Linux kernel >= 5.10 (6.6+ for TCX links) with `CONFIG_BPF_SYSCALL=y`, `CONFIG_BPF_JIT=y`, and `/sys/kernel/btf/vmlinux`
- `libbpf` >= 1.4 (`libbpf-dev`), `libelf-dev`, `zlib1g-dev`, C11 compiler (`cc`)
- Elixir >= 1.17, Erlang/OTP >= 27
- `clang` and `bpftool` for `Refract.Compiler.C` (not required for `Refract.Compiler.Pure`)

## Building and Testing

```sh
mix compile --warnings-as-errors
mix test
```

To run the end-to-end live verification script against an isolated `veth` pair inside a dedicated network namespace:

```sh
sudo nsenter --net=/var/run/netns/refract_test \
  mix run examples/live_verify.exs --ifname veth0 --peer-ip 192.0.2.2
```
