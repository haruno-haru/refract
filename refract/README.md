# Refract (`:refract`)

Core standalone Mix package for **Refract** with zero `clang` or LLVM dependencies.

## Features

- **Pure-Elixir eBPF Compiler (`Refract.Compiler.Pure`)**: Emits little-endian ELF64 (`EM_BPF`) objects with `.BTF`, `.BTF.ext`, BTF-defined maps (including lock-free `BPF_MAP_TYPE_PERCPU_ARRAY`), and `R_BPF_64_64` relocations on both macOS and Linux.
- **Managed Atomic Lifecycle (`Refract.Server`)**:
  - OTP `GenServer` owning RAII `ErlNifResourceType` handles (`refract_object`, `refract_link`, `refract_ringbuf`, `refract_stats`, `refract_memfd`, `refract_pinned_map`).
  - Transactional `hot_swap/2..3` reuses live map FDs (`bpf_map__reuse_fd`), verifies and loads the replacement object on a dirty IO scheduler, swaps the active kernel `bpf_link` atomically (`bpf_link__update_program`), and rolls back cleanly on verifier rejection.
  - Optional `/sys/fs/bpf` pinning (`pin_dir`) keeps pinned links and maps live in the kernel across restarts or crashes until `unpin_and_stop/1..2`.
- **Bounded & Packed Zero-Polling Ring Buffer Streaming (`Refract.RingBuf`)**:
  - Integrates `ring_buffer__epoll_fd` with BEAM `enif_select` for zero polling threads and zero idle wakeups.
  - Bounded `consume/2` (`max_events`) and single-binary `consume_packed/2` (`max_events`, `max_bytes`, plus `decode_packed/1` and `fold_packed/3`) yield cooperatively back to the BEAM scheduler when `has_more == true`.
- **Per-CPU Maps & Kernel Telemetry (`Refract.Map`, `Refract.Telemetry`)**:
  - Native `PERCPU_ARRAY` / `PERCPU_HASH` lookups (`lookup_percpu/2..3`), in-C `u64` summation (`lookup_percpu_sum_u64/2..3`), uniform/per-CPU updates (`update_percpu/3..5`), and `num_possible_cpus/0`.
  - `enable_stats: false` by default with live runtime toggling via `Refract.enable_stats/1` and `Refract.disable_stats/1`, plus `prog_info`, `link_info`, `list_*`, and `lookup_batch`.

## Module Layout

```text
Refract                     Top-level public facade (compile_pure, attach, hot_swap, status, stats)
|-- Refract.Server          OTP GenServer owning object, link, ringbuf, stats, pins, and hot-swap
|-- Refract.Map             Map CRUD, per-CPU lookup/sum/update, batch lookup, pin/open_pinned, reuse_fd
|-- Refract.Link            XDP, TCX, tracepoint attach, update_program, pin/unpin/open_pinned, destroy
|-- Refract.RingBuf         Bounded/packed enif_select ring buffer open, select, consume, decode/fold
|-- Refract.Telemetry       Runtime stats guard, prog/link info, and kernel ID listing
|-- Refract.Compiler.Pure   Zero-clang pure-Elixir eBPF ISA v3 + ELF64 + BTF compiler
`-- Refract.Native          Private NIF bindings to priv/refract_nif.so (c_src/refract_nif.c)
```

## Optional C CO-RE Compilation

`:refract` contains no `clang` code. To compile C eBPF sources (`{:c, source}` / `{:c_source, source}` or `Refract.compile_c/2`), add the companion [`:refract_c`](../refract_c/README.md) package to your dependencies; `:refract` detects `Refract.Compiler.C` automatically at runtime.

## Quick Usage

```elixir
{:ok, elf, _compile_us} =
  Refract.Compiler.Pure.xdp_packet_counter(name: "pure_xdp_cnt", map_name: "pkt_cnt")

{:ok, srv} = Refract.attach(elf, {:xdp, "veth0"}, program: "pure_xdp_cnt")
{:ok, <<packets::little-64>>} = Refract.Server.map_lookup(srv, "pkt_cnt", <<0::little-32>>)
```

## Requirements

- Elixir >= 1.17, Erlang/OTP >= 27
- On Linux (to build `priv/refract_nif.so` and run against the kernel): kernel >= 5.10 (6.6+ for TCX), `libbpf` >= 1.4 (`libbpf-dev`), `libelf-dev`, `zlib1g-dev`, C11 compiler (`cc`)
- On macOS: `mix compile` and `mix test` skip the Linux NIF build automatically and run the pure-Elixir compiler and unit tests natively.

## Building and Testing

```sh
mix compile --warnings-as-errors
mix test
```
