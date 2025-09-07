defmodule Refract.Compiler.C do
  @moduledoc """
  Live C CO-RE eBPF compiler invoking clang in-memory via Linux `memfd_create`
  and stdout.

  Caches a single kernel `vmlinux.h` dumped from `/sys/kernel/btf/vmlinux`
  via `bpftool`, then compiles C source directly to an ELF64 binary in memory
  with `clang -O2 -g -target bpf -mcpu=v3 -c -o -`.
  """

  alias Refract.Native

  @default_btf_path "/sys/kernel/btf/vmlinux"

  @doc """
  Ensures `vmlinux.h` exists in `cache_dir`, dumping it once from kernel BTF.
  """
  def ensure_vmlinux_h(opts \\ []) do
    btf_path = Keyword.get(opts, :btf_path, @default_btf_path)
    cache_dir = Keyword.get(opts, :vmlinux_dir) || default_vmlinux_dir()
    vmlinux_path = Path.join(cache_dir, "vmlinux.h")

    if File.regular?(vmlinux_path) and File.stat!(vmlinux_path).size > 0 do
      {:ok, cache_dir}
    else
      File.mkdir_p!(cache_dir)

      bpftool =
        case Keyword.fetch(opts, :bpftool) do
          {:ok, path} -> path
          :error -> System.find_executable("bpftool")
        end

      if is_nil(bpftool) do
        {:error, :bpftool_not_found}
      else
        case System.cmd(bpftool, ["btf", "dump", "file", btf_path, "format", "c"],
               stderr_to_stdout: false
             ) do
          {header, 0} when byte_size(header) > 0 ->
            tmp = Path.join(cache_dir, ".vmlinux.h.#{System.unique_integer([:positive])}")
            File.write!(tmp, header)
            File.rename!(tmp, vmlinux_path)
            {:ok, cache_dir}

          {out, status} ->
            {:error, {:bpftool_failed, status, out}}
        end
      end
    end
  end

  @doc """
  Compiles C source to an eBPF ELF64 object binary in memory.

  Returns `{:ok, elf_binary}` or `{:error, reason}`.
  """
  def compile(c_source, opts \\ []) when is_binary(c_source) do
    case compile_timed(c_source, opts) do
      {:ok, elf, _elapsed_us} -> {:ok, elf}
      {:error, _} = err -> err
    end
  end

  @doc """
  Compiles C source to an eBPF ELF64 binary and returns elapsed microseconds.
  """
  def compile_timed(c_source, opts \\ []) when is_binary(c_source) do
    clang =
      case Keyword.fetch(opts, :clang) do
        {:ok, path} -> path
        :error -> System.find_executable("clang")
      end

    if is_nil(clang) do
      {:error, :clang_not_found}
    else
      with {:ok, vmlinux_dir} <- maybe_ensure_vmlinux(opts) do
        t0 = System.monotonic_time(:microsecond)
        res = do_compile(clang, c_source, vmlinux_dir, opts)
        elapsed_us = System.monotonic_time(:microsecond) - t0

        case res do
          {:ok, elf} -> {:ok, elf, elapsed_us}
          {:error, _} = err -> err
        end
      end
    end
  end

  defp maybe_ensure_vmlinux(opts) do
    if Keyword.get(opts, :vmlinux, true) do
      ensure_vmlinux_h(opts)
    else
      {:ok, nil}
    end
  end

  defp do_compile(clang, c_source, vmlinux_dir, opts) do
    with_source_path(c_source, fn src_path ->
      args = build_clang_args(src_path, vmlinux_dir, opts)

      case System.cmd(clang, args, stderr_to_stdout: false) do
        {elf_bin, 0} when byte_size(elf_bin) > 0 ->
          {:ok, elf_bin}

        {_out, status} ->
          {diag, _} = System.cmd(clang, args, stderr_to_stdout: true)
          {:error, {:clang_failed, status, diag}}
      end
    end)
  end

  defp with_source_path(c_source, fun) do
    memfd_result =
      try do
        Native.memfd_write("refract_src.c", c_source)
      rescue
        ErlangError -> {:error, :nif_not_loaded}
      end

    case memfd_result do
      {:ok, memfd_res, proc_path} ->
        try do
          fun.(proc_path)
        after
          Native.memfd_close(memfd_res)
        end

      {:error, _} ->
        tmp_path =
          Path.join(
            System.tmp_dir!(),
            "refract_#{System.unique_integer([:positive])}.c"
          )

        File.write!(tmp_path, c_source)

        try do
          fun.(tmp_path)
        after
          File.rm(tmp_path)
        end
    end
  end

  defp build_clang_args(src_path, vmlinux_dir, opts) do
    mcpu = Keyword.get(opts, :mcpu, "v3")
    opt_level = Keyword.get(opts, :opt_level, "-O2")
    extra_includes = Keyword.get(opts, :include_dirs, [])
    extra_flags = Keyword.get(opts, :extra_flags, [])

    include_dirs =
      ([vmlinux_dir] ++ extra_includes ++ cpath_dirs() ++ multiarch_include_dirs())
      |> Enum.reject(&is_nil/1)
      |> Enum.uniq()
      |> Enum.filter(&File.dir?/1)

    include_args = Enum.flat_map(include_dirs, fn dir -> ["-I", dir] end)

    [
      opt_level,
      "-g",
      "-target",
      "bpf",
      "-mcpu=#{mcpu}",
      "-D__TARGET_ARCH_#{target_arch()}",
      "-Wall",
      "-Wno-unused-value",
      "-Wno-pointer-sign"
    ] ++ include_args ++ extra_flags ++ ["-x", "c", "-c", src_path, "-o", "-"]
  end

  defp cpath_dirs do
    case System.get_env("CPATH") do
      nil -> []
      "" -> []
      val -> String.split(val, ":", trim: true)
    end
  end

  defp multiarch_include_dirs do
    arch = :erlang.system_info(:system_architecture) |> List.to_string()

    cond do
      String.starts_with?(arch, "aarch64") ->
        ["/usr/include/aarch64-linux-gnu"]

      String.starts_with?(arch, "x86_64") ->
        ["/usr/include/x86_64-linux-gnu"]

      true ->
        []
    end
  end

  defp target_arch do
    arch = :erlang.system_info(:system_architecture) |> List.to_string()

    cond do
      String.starts_with?(arch, "aarch64") -> "arm64"
      String.starts_with?(arch, "x86_64") -> "x86"
      String.starts_with?(arch, "riscv64") -> "riscv"
      true -> "arm64"
    end
  end

  defp default_vmlinux_dir do
    release =
      case System.cmd("uname", ["-r"]) do
        {rel, 0} -> String.trim(rel)
        _ -> "default"
      end

    Path.join(System.tmp_dir!(), "refract_vmlinux_#{release}")
  end
end
