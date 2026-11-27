defmodule Refract.Compiler.C do
  @moduledoc """
  C CO-RE eBPF compiler implementing `@behaviour Refract.Compiler` for
  `use RefractC` modules and direct `{:c, source}` compilation.

  Compiles generated or raw C source in memory via Linux `memfd_create` (with
  temporary file fallback on non-Linux hosts) and `clang -O2 -g -target bpf
  -mcpu=v3 -c -o -`, with optional static BPF `.bpf.o` object linking via
  `bpftool gen object`.
  """

  @behaviour Refract.Compiler

  alias Refract.IR
  alias Refract.Native
  alias RefractC.Codegen

  @default_btf_path "/sys/kernel/btf/vmlinux"
  @et_rel 1
  @em_bpf 247

  @doc """
  Implements `c:Refract.Compiler.compile_ir/2` for `use RefractC` modules.

  Lowers `%Refract.IR.Module{}` via `RefractC.Codegen.generate/2`, compiles the
  C CO-RE source with `clang -target bpf`, and statically links any
  `link_objects:` (`EM_BPF` `.bpf.o`) via `bpftool gen object`.

  Returns `{:ok, %{elf: bin, ir: valid_ir, c_source: c_src, source_map: %{}, elapsed_us: us}}`.
  """
  @impl Refract.Compiler
  def compile_ir(%IR.Module{} = ir_module, opts \\ []) when is_list(opts) do
    t0 = System.monotonic_time(:microsecond)
    merged_opts = Keyword.merge(ir_module.compiler_opts || [], opts)

    debug_trace =
      Keyword.get(merged_opts, :debug_trace, Map.get(ir_module.meta, :debug_trace, false))

    prepared_ir =
      if debug_trace do
        IR.with_debug_trace(ir_module, merged_opts)
      else
        IR.normalize(ir_module)
      end

    validate_opts =
      merged_opts
      |> Keyword.put(:debug_trace, debug_trace)
      |> Keyword.put_new(:max_instructions, 1_000_000)
      |> Keyword.put_new(:max_branches, 100_000)

    with {:ok, valid_ir} <- IR.validate(prepared_ir, validate_opts),
         {:ok, header_mode, vmlinux_dir} <- resolve_header_mode(merged_opts),
         {:ok, c_source} <-
           Codegen.generate(valid_ir,
             header_mode: header_mode,
             includes: Keyword.get(merged_opts, :includes, []),
             debug_trace: debug_trace
           ),
         compile_opts =
           merged_opts
           |> Keyword.put(:vmlinux, header_mode == :vmlinux)
           |> maybe_put_opt(:vmlinux_dir, vmlinux_dir),
         {:ok, elf} <- compile(c_source, compile_opts),
         {:ok, final_elf} <- maybe_link_objects(elf, merged_opts) do
      elapsed_us = System.monotonic_time(:microsecond) - t0

      {:ok,
       %{
         elf: final_elf,
         ir: valid_ir,
         c_source: c_source,
         source_map: %{},
         elapsed_us: elapsed_us
       }}
    end
  end

  @doc """
  Statically links one or more precompiled BPF-target `.bpf.o` objects
  (`EM_BPF`, `ET_REL`) into `primary_elf` via `bpftool gen object`.

  Only kernel BPF relocatable objects (`e_type=ET_REL`, `e_machine=EM_BPF=247`)
  are accepted; userspace native `.o`/`.so`/`libc` binaries cannot be linked
  into Linux kernel eBPF.
  """
  @spec link_objects(binary(), [String.t()], keyword()) :: {:ok, binary()} | {:error, term()}
  def link_objects(primary_elf, object_paths, opts \\ [])

  def link_objects(primary_elf, [], _opts) when is_binary(primary_elf), do: {:ok, primary_elf}

  def link_objects(primary_elf, object_paths, opts)
      when is_binary(primary_elf) and is_list(object_paths) and is_list(opts) do
    caller_dir = Keyword.get(opts, :caller_dir)

    with :ok <- validate_bpf_elf_binary(primary_elf, "<primary_object>"),
         {:ok, resolved_paths} <- resolve_and_validate_link_objects(object_paths, caller_dir),
         {:ok, bpftool} <- find_bpftool(opts) do
      run_bpftool_link(bpftool, primary_elf, resolved_paths)
    end
  end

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

  # ==================== Header Mode & Linker Helpers ====================

  defp resolve_header_mode(opts) do
    pref =
      cond do
        Keyword.has_key?(opts, :vmlinux_h) -> Keyword.get(opts, :vmlinux_h)
        Keyword.has_key?(opts, :vmlinux) -> Keyword.get(opts, :vmlinux)
        true -> :auto
      end

    case pref do
      false ->
        {:ok, :standalone, nil}

      true ->
        with {:ok, dir} <- ensure_vmlinux_h(opts) do
          {:ok, :vmlinux, dir}
        end

      :auto ->
        if :os.type() == {:unix, :linux} and bpf_helpers_available?(opts) do
          case ensure_vmlinux_h(opts) do
            {:ok, dir} -> {:ok, :vmlinux, dir}
            {:error, _} -> {:ok, :standalone, nil}
          end
        else
          {:ok, :standalone, nil}
        end

      other ->
        {:error, {:invalid_vmlinux_option, other}}
    end
  end

  defp bpf_helpers_available?(opts) do
    caller_dir = Keyword.get(opts, :caller_dir)
    extra_dirs = resolve_include_dirs(Keyword.get(opts, :include_dirs, []), caller_dir)

    candidates =
      (extra_dirs ++
         cpath_dirs() ++ multiarch_include_dirs() ++ ["/usr/include", "/usr/local/include"])
      |> Enum.uniq()

    Enum.any?(candidates, fn dir ->
      File.regular?(Path.join(dir, "bpf/bpf_helpers.h")) and
        File.regular?(Path.join(dir, "bpf/bpf_endian.h"))
    end)
  end

  defp maybe_link_objects(elf, opts) do
    case Keyword.get(opts, :link_objects, []) do
      [] -> {:ok, elf}
      nil -> {:ok, elf}
      paths when is_list(paths) -> link_objects(elf, paths, opts)
      other -> {:error, {:invalid_link_objects, other}}
    end
  end

  defp resolve_and_validate_link_objects(paths, caller_dir) do
    Enum.reduce_while(paths, {:ok, []}, fn raw_path, {:ok, acc} ->
      if not is_binary(raw_path) or raw_path == "" do
        {:halt, {:error, {:invalid_link_object_path, raw_path}}}
      else
        resolved = resolve_path(raw_path, caller_dir)

        cond do
          not File.regular?(resolved) ->
            {:halt, {:error, {:link_object_not_found, raw_path}}}

          true ->
            case File.read(resolved) do
              {:ok, bin} ->
                case validate_bpf_elf_binary(bin, raw_path) do
                  :ok -> {:cont, {:ok, [resolved | acc]}}
                  {:error, _} = err -> {:halt, err}
                end

              {:error, reason} ->
                {:halt, {:error, {:link_object_read_failed, raw_path, reason}}}
            end
        end
      end
    end)
    |> case do
      {:ok, resolved} -> {:ok, Enum.reverse(resolved)}
      {:error, _} = err -> err
    end
  end

  defp validate_bpf_elf_binary(
         <<0x7F, "ELF", 2, 1, 1, _osabi, _pad::64, @et_rel::little-16, @em_bpf::little-16,
           _rest::binary>>,
         _path
       ) do
    :ok
  end

  defp validate_bpf_elf_binary(_bin, path) do
    {:error,
     {:invalid_link_object, path,
      "expected relocatable BPF ELF64 object (EM_BPF, e_machine=247, .bpf.o); userspace native .o/.so/libc binaries cannot be linked into Linux kernel eBPF"}}
  end

  defp find_bpftool(opts) do
    bpftool =
      case Keyword.fetch(opts, :bpftool) do
        {:ok, path} -> path
        :error -> System.find_executable("bpftool")
      end

    if is_binary(bpftool) and bpftool != "" do
      {:ok, bpftool}
    else
      {:error,
       {:bpftool_not_found,
        "bpftool is required to statically link link_objects: via 'bpftool gen object'"}}
    end
  end

  defp run_bpftool_link(bpftool, primary_elf, resolved_paths) do
    tmp_dir = Path.join(System.tmp_dir!(), "refract_link_#{System.unique_integer([:positive])}")
    File.mkdir_p!(tmp_dir)
    main_obj = Path.join(tmp_dir, "main.bpf.o")
    out_obj = Path.join(tmp_dir, "linked.bpf.o")

    try do
      File.write!(main_obj, primary_elf)
      args = ["gen", "object", out_obj, main_obj | resolved_paths]

      case System.cmd(bpftool, args, stderr_to_stdout: true) do
        {_out, 0} ->
          case File.read(out_obj) do
            {:ok, linked} when byte_size(linked) > 0 ->
              with :ok <- validate_bpf_elf_binary(linked, out_obj) do
                {:ok, linked}
              end

            {:ok, _} ->
              {:error, {:bpftool_link_failed, :empty_output}}

            {:error, reason} ->
              {:error, {:bpftool_link_read_failed, reason}}
          end

        {out, status} ->
          {:error, {:bpftool_link_failed, status, out}}
      end
    after
      File.rm_rf(tmp_dir)
    end
  end

  # ==================== Clang Invocation ====================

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
    caller_dir = Keyword.get(opts, :caller_dir)
    extra_includes = resolve_include_dirs(Keyword.get(opts, :include_dirs, []), caller_dir)
    defines = build_define_args(Keyword.get(opts, :defines, []))
    cflags = Keyword.get(opts, :cflags, [])
    extra_flags = Keyword.get(opts, :extra_flags, [])

    user_include_dirs =
      (extra_includes ++ cpath_dirs())
      |> Enum.reject(&is_nil/1)
      |> Enum.uniq()
      |> Enum.filter(&File.dir?/1)

    system_include_dirs =
      ([vmlinux_dir] ++ multiarch_include_dirs())
      |> Enum.reject(&is_nil/1)
      |> Enum.reject(&(&1 in user_include_dirs))
      |> Enum.uniq()
      |> Enum.filter(&File.dir?/1)

    include_args =
      Enum.flat_map(user_include_dirs, fn dir -> ["-I", dir] end) ++
        Enum.flat_map(system_include_dirs, fn dir -> ["-isystem", dir] end)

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
    ] ++
      include_args ++ defines ++ cflags ++ extra_flags ++ ["-x", "c", "-c", src_path, "-o", "-"]
  end

  defp build_define_args(defines) when is_map(defines) do
    defines |> Enum.sort_by(fn {k, _} -> to_string(k) end) |> build_define_args()
  end

  defp build_define_args(defines) when is_list(defines) do
    Enum.flat_map(defines, fn
      {_k, false} -> []
      {_k, nil} -> []
      {k, true} -> ["-D#{k}"]
      {k, v} -> ["-D#{k}=#{v}"]
      flag when is_binary(flag) -> ["-D#{flag}"]
    end)
  end

  defp build_define_args(_), do: []

  defp resolve_include_dirs(dirs, caller_dir) when is_list(dirs) do
    Enum.map(dirs, &resolve_path(&1, caller_dir))
  end

  defp resolve_include_dirs(_, _), do: []

  defp resolve_path(path, caller_dir) when is_binary(path) do
    cond do
      Path.type(path) == :absolute ->
        path

      is_binary(caller_dir) and File.exists?(Path.expand(path, caller_dir)) ->
        Path.expand(path, caller_dir)

      File.exists?(Path.expand(path)) ->
        Path.expand(path)

      is_binary(caller_dir) ->
        Path.expand(path, caller_dir)

      true ->
        Path.expand(path)
    end
  end

  defp maybe_put_opt(opts, _k, nil), do: opts
  defp maybe_put_opt(opts, k, v), do: Keyword.put(opts, k, v)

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
