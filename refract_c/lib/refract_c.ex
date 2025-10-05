defmodule RefractC do
  @moduledoc """
  Optional C CO-RE eBPF compiler companion package for `:refract`.

  Convenience facade delegating to `Refract.Compiler.C`, which compiles C eBPF
  sources in memory via Linux `memfd_create`, `clang`, and a cached kernel
  `vmlinux.h`.

  When `:refract_c` is added as a dependency alongside `:refract`, functions on
  `Refract` (`Refract.compile_c/2`, `Refract.compile_c_timed/2`,
  `Refract.ensure_vmlinux_h/1`, and `{:c, source}` / `{:c_source, source}`
  inputs in `Refract.attach/3`, `Refract.Server`, and `Refract.hot_swap/3`)
  automatically discover and dispatch to `Refract.Compiler.C`.
  """

  alias Refract.Compiler.C

  defdelegate compile(c_source, opts \\ []), to: C
  defdelegate compile_timed(c_source, opts \\ []), to: C
  defdelegate ensure_vmlinux_h(opts \\ []), to: C
end
