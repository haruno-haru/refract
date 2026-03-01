# Refract C Compiler (`:refract_c`)

[![Hex.pm](https://img.shields.io/hexpm/v/refract_c.svg?style=flat&color=blue)](https://hex.pm/packages/refract_c)

Optional companion Mix package providing live in-memory C CO-RE eBPF compilation (`Refract.Compiler.C` and `RefractC`) for [`:refract`](../refract/README.md).

## Quick Example

```elixir
c_v1 = """
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u64);
} pkt_cnt SEC(".maps");

SEC("xdp")
int xdp_monitor(struct xdp_md *ctx) {
  __u32 key = 0;
  __u64 *val = bpf_map_lookup_elem(&pkt_cnt, &key);
  if (val) __sync_fetch_and_add(val, 1);
  return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
"""

# Compile C in memory (Linux memfd_create + clang -target bpf -o -)
{:ok, elf} = RefractC.compile(c_v1)

# Or attach and atomically hot-swap C sources directly through Refract
{:ok, srv} = Refract.attach({:c, c_v1}, {:xdp, "veth0"}, program: "xdp_monitor")
{:ok, swap_meta} = Refract.hot_swap(srv, {:c, c_v2})
```

## Installation

Add `:refract_c` to your dependencies in `mix.exs` (it depends on `:refract` and is discovered automatically at runtime):

```elixir
def deps do
  [
    {:refract_c, "~> 0.1.0"}
  ]
end
```

## Features

- **In-Memory C CO-RE Compilation (`Refract.Compiler.C`)**: Feeds C source to `clang -O2 -g -target bpf -mcpu=v3 -c -o -` via Linux `memfd_create` (with temporary file fallback on non-Linux hosts) and reads the compiled ELF64 object directly from stdout.
- **Cached `vmlinux.h` Management**: Dumps kernel BTF once from `/sys/kernel/btf/vmlinux` via `bpftool` into a per-kernel cache directory.
- **Automatic `:refract` Integration**: Adding `:refract_c` to your dependencies automatically enables `Refract.compile_c/2`, `Refract.compile_c_timed/2`, `Refract.ensure_vmlinux_h/1`, and `{:c, source}` / `{:c_source, source}` sources in `Refract.attach/3`, `Refract.Server`, and `Refract.hot_swap/3`.

## Requirements

- Elixir >= 1.17, Erlang/OTP >= 27
- `clang` with BPF target support (`-target bpf`)
- `bpftool` and `/sys/kernel/btf/vmlinux` on Linux for CO-RE `vmlinux.h` generation

## Building and Testing

```sh
mix compile --warnings-as-errors
mix test
```

To run the full Linux live verification script exercising both `:refract` and `:refract_c` inside an isolated network namespace:

```sh
sudo nsenter --net=/var/run/netns/refract_test \
  mix run examples/live_verify.exs --ifname veth0 --peer-ip 192.0.2.2
```
