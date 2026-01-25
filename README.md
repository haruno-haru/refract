# Refract

[![Hex.pm](https://img.shields.io/hexpm/v/refract.svg?style=flat&color=blue&label=refract)](https://hex.pm/packages/refract)
[![Hex.pm](https://img.shields.io/hexpm/v/refract_c.svg?style=flat&color=blue&label=refract_c)](https://hex.pm/packages/refract_c)

**Refract** is an Elixir/BEAM eBPF compiler, fused `Plug` pipeline DSL, and managed runtime monorepo organized as independent, additive Mix packages:

| Package | Path | Description |
| --- | --- | --- |
| `:refract` | [refract/](refract/README.md) | Pure core runtime and compiler: `use Refract` multi-hook DSL, fused `Refract.Plug` compiler (zero `clang`, macOS AOT `bpfel` ELF64 + BTF), `Refract.Schema` codecs and live `Refract.Migration`, `Refract.Sim` + `Refract.Test` (`BPF_PROG_TEST_RUN`), `Refract.Probe`, live zero-downtime `debug/undebug`, source-mapped verifier diagnostics, `libbpf` C11 NIF, atomic `BPF_LINK_UPDATE` hot-swap, bpffs pinning, `LPM_TRIE` / `LRU_HASH` / `PERCPU` maps, and zero-polling `enif_select` ring buffers. |
| `:refract_c` | [refract_c/](refract_c/README.md) | Optional C CO-RE compiler companion (`Refract.Compiler.C` / `RefractC`) using Linux `memfd_create`, `clang`, and cached `vmlinux.h`. Automatically discovered by `:refract` when present. |

## Building and Testing

Each package builds and tests independently on both macOS (pure-Elixir compiler, `Refract.Sim` simulator, and unit tests; Linux NIF build is skipped automatically) and Linux (full `libbpf` C11 NIF build, `BPF_PROG_TEST_RUN`, and kernel tests):

```sh
# Core pure package (zero clang dependency)
cd refract
mix compile --warnings-as-errors
mix test

# Optional C CO-RE companion package
cd ../refract_c
mix compile --warnings-as-errors
mix test
```

To run the full Linux live verification suite exercising both `:refract` and `:refract_c` against an isolated `veth` pair inside a dedicated network namespace:

```sh
cd refract_c
sudo nsenter --net=/var/run/netns/refract_test \
  mix run examples/live_verify.exs --ifname veth0 --peer-ip 192.0.2.2
```
