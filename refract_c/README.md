# Refract C Compiler (`:refract_c`)

[![Hex.pm](https://img.shields.io/hexpm/v/refract_c.svg?style=flat&color=blue)](https://hex.pm/packages/refract_c)

Optional companion Mix package providing live in-memory C CO-RE eBPF compilation (`Refract.Compiler.C` and `RefractC`) for [`:refract`](../refract/README.md).

## Features

- **In-Memory C CO-RE Compilation (`Refract.Compiler.C`)**: Feeds C source to `clang -O2 -g -target bpf -mcpu=v3 -c -o -` via Linux `memfd_create` (with temporary file fallback on non-Linux hosts) and reads the compiled ELF64 object directly from stdout.
- **Cached `vmlinux.h` Management**: Dumps kernel BTF once from `/sys/kernel/btf/vmlinux` via `bpftool` into a per-kernel cache directory.
- **Automatic `:refract` Integration**: Adding `:refract_c` to your dependencies automatically enables `Refract.compile_c/2`, `Refract.compile_c_timed/2`, `Refract.ensure_vmlinux_h/1`, and `{:c, source}` / `{:c_source, source}` sources in `Refract.attach/3`, `Refract.Server`, and `Refract.hot_swap/3`.

## Quick Usage

```elixir
# Add both :refract and :refract_c (or :refract_c, which depends on :refract)
{:ok, elf} = RefractC.compile(c_source)

# Or pass C source directly through the Refract facade
{:ok, srv} =
  Refract.attach(
    {:c, v1_c_source},
    {:xdp, "veth0"},
    program: "xdp_monitor",
    ringbuf_map: "events_rb",
    on_event: fn sample_bin -> IO.inspect(byte_size(sample_bin)) end
  )

{:ok, swap_meta} = Refract.hot_swap(srv, {:c, v2_c_source})
```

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
