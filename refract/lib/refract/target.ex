defmodule Refract.Target do
  @moduledoc """
  Ergonomic target validation and resolution for `Refract` kernel attachments.

      {:ok, {:cgroup, "/sys/fs/cgroup/system.slice/nginx.service"}} =
        Refract.Target.resolve({:systemd, "nginx.service"})

      {:ok, "/lib/aarch64-linux-gnu/libssl.so.3"} =
        Refract.Target.find_process_library(os_pid, "libssl.so")

  Supported targets:
    * `:none` - load without attaching
    * `:auto` - auto-attach via `bpf_program__attach` using ELF `SEC(...)` metadata
    * `{:xdp, ifspec}` / `{:xdp, ifspec, opts}`
    * `{:tcx, ifspec, :ingress | :egress}` / with `opts`
    * `{:cgroup, path}` | `{:systemd, unit}` | `{:pid, os_pid}`
    * `{:tracepoint, category, name}` / with `opts`
    * `{:raw_tracepoint, name}` / with `opts`
    * `{:kprobe | :kretprobe, fn_name}` / with `opts`
    * `{:uprobe | :uretprobe, bin_path, sym_or_off}` / with `opts`
    * `{:fentry | :fexit | :fmod_ret, fn_name}` / with `opts`
    * `{:lsm, hook}` / with `opts`
    * `{:freplace, target_prog_ref, fn_name}` / with `opts`
    * `:iter` | `{:iter, opts}`
  """

  alias Refract.Native

  @default_cgroup_root "/sys/fs/cgroup"
  @default_proc_root "/proc"

  @type ifspec :: String.t() | pos_integer()
  @type direction :: :ingress | :egress
  @type sym_or_offset :: String.t() | non_neg_integer()
  @type freplace_target ::
          pos_integer()
          | {reference(), String.t()}
          | {pid() | atom(), atom() | String.t()}
          | pid()

  @type t ::
          :none
          | :auto
          | :iter
          | {:iter, keyword()}
          | {:xdp, ifspec()}
          | {:xdp, ifspec(), keyword()}
          | {:tcx, ifspec(), direction()}
          | {:tcx, ifspec(), direction(), keyword()}
          | {:cgroup, String.t()}
          | {:systemd, String.t()}
          | {:pid, pos_integer()}
          | {:tracepoint, String.t(), String.t()}
          | {:tracepoint, String.t(), String.t(), keyword()}
          | {:raw_tracepoint, String.t()}
          | {:raw_tracepoint, String.t(), keyword()}
          | {:kprobe, String.t()}
          | {:kprobe, String.t(), keyword()}
          | {:kretprobe, String.t()}
          | {:kretprobe, String.t(), keyword()}
          | {:uprobe, String.t(), sym_or_offset()}
          | {:uprobe, String.t(), sym_or_offset(), keyword()}
          | {:uretprobe, String.t(), sym_or_offset()}
          | {:uretprobe, String.t(), sym_or_offset(), keyword()}
          | {:fentry, String.t()}
          | {:fentry, String.t(), keyword()}
          | {:fexit, String.t()}
          | {:fexit, String.t(), keyword()}
          | {:fmod_ret, String.t()}
          | {:fmod_ret, String.t(), keyword()}
          | {:lsm, String.t()}
          | {:lsm, String.t(), keyword()}
          | {:freplace, freplace_target(), String.t()}
          | {:freplace, freplace_target(), String.t(), keyword()}

  @doc """
  Resolves a high-level attachment target into a concrete kernel attach spec.

  Options (primarily for testing or custom mount points):
    * `:cgroup_root` - cgroup v2 mount root (default `"/sys/fs/cgroup"`)
    * `:proc_root` - procfs root (default `"/proc"`)
    * `:os_type` - OS tuple override (default `:os.type()`)
    * `:check_exists` - verify cgroup directory exists on Linux (default `true`)
    * `:dir_exists?` - predicate `fn path -> boolean()` (default `&File.dir?/1`)
    * `:path_exists?` - predicate `fn path -> boolean()` (default `&File.exists?/1`)
    * `:read_file` - reader `fn path -> {:ok, bin} | {:error, reason}` (default `&File.read/1`)
    * `:cmd_runner` - runner `fn cmd, args, opts -> {out, status}` (default `&System.cmd/3`)
  """
  @spec resolve(term(), keyword()) :: {:ok, t()} | {:error, term()}
  def resolve(target, opts \\ []) when is_list(opts) do
    case target do
      :none ->
        {:ok, :none}

      :auto ->
        {:ok, :auto}

      :iter ->
        {:ok, {:iter, []}}

      {:iter, iter_opts} when is_list(iter_opts) ->
        with :ok <- validate_keyword_opts(iter_opts, :invalid_iter_options) do
          {:ok, {:iter, iter_opts}}
        end

      {:xdp, ifspec} ->
        with :ok <- validate_ifspec(ifspec) do
          {:ok, {:xdp, ifspec}}
        end

      {:xdp, ifspec, xdp_opts} when is_list(xdp_opts) ->
        with :ok <- validate_ifspec(ifspec),
             :ok <- validate_keyword_opts(xdp_opts, :invalid_xdp_options) do
          {:ok, {:xdp, ifspec, xdp_opts}}
        end

      {:tcx, ifspec, dir} when dir in [:ingress, :egress] ->
        with :ok <- validate_ifspec(ifspec) do
          {:ok, {:tcx, ifspec, dir}}
        end

      {:tcx, ifspec, dir, tcx_opts} when dir in [:ingress, :egress] and is_list(tcx_opts) ->
        with :ok <- validate_ifspec(ifspec),
             :ok <- validate_keyword_opts(tcx_opts, :invalid_tcx_options) do
          {:ok, {:tcx, ifspec, dir, tcx_opts}}
        end

      {:cgroup, path} ->
        resolve_cgroup_path(path, opts)

      {:systemd, unit} ->
        resolve_systemd_unit(unit, opts)

      {:pid, os_pid} ->
        resolve_pid_cgroup(os_pid, opts)

      {:tracepoint, category, name} ->
        with :ok <- validate_non_empty_cstr(category, {:invalid_tracepoint_category, category}),
             :ok <- validate_non_empty_cstr(name, {:invalid_tracepoint_name, name}) do
          {:ok, {:tracepoint, category, name}}
        end

      {:tracepoint, category, name, tp_opts} when is_list(tp_opts) ->
        with :ok <- validate_non_empty_cstr(category, {:invalid_tracepoint_category, category}),
             :ok <- validate_non_empty_cstr(name, {:invalid_tracepoint_name, name}),
             :ok <- validate_keyword_opts(tp_opts, :invalid_tracepoint_options) do
          {:ok, {:tracepoint, category, name, tp_opts}}
        end

      {:raw_tracepoint, name} ->
        with :ok <- validate_non_empty_cstr(name, {:invalid_raw_tracepoint_name, name}) do
          {:ok, {:raw_tracepoint, name}}
        end

      {:raw_tracepoint, name, rt_opts} when is_list(rt_opts) ->
        with :ok <- validate_non_empty_cstr(name, {:invalid_raw_tracepoint_name, name}),
             :ok <- validate_keyword_opts(rt_opts, :invalid_raw_tracepoint_options) do
          {:ok, {:raw_tracepoint, name, rt_opts}}
        end

      {kind, fn_name} when kind in [:kprobe, :kretprobe] ->
        with :ok <- validate_non_empty_cstr(fn_name, {:invalid_kprobe_target, fn_name}) do
          {:ok, {kind, fn_name}}
        end

      {kind, fn_name, kp_opts} when kind in [:kprobe, :kretprobe] and is_list(kp_opts) ->
        with :ok <- validate_non_empty_cstr(fn_name, {:invalid_kprobe_target, fn_name}),
             :ok <- validate_keyword_opts(kp_opts, :invalid_kprobe_options) do
          {:ok, {kind, fn_name, kp_opts}}
        end

      {kind, bin_path, sym_or_off} when kind in [:uprobe, :uretprobe] ->
        with :ok <- validate_non_empty_cstr(bin_path, {:invalid_uprobe_binary, bin_path}),
             :ok <- validate_uprobe_sym_or_off(sym_or_off) do
          {:ok, {kind, bin_path, sym_or_off}}
        end

      {kind, bin_path, sym_or_off, up_opts}
      when kind in [:uprobe, :uretprobe] and is_list(up_opts) ->
        with :ok <- validate_non_empty_cstr(bin_path, {:invalid_uprobe_binary, bin_path}),
             :ok <- validate_uprobe_sym_or_off(sym_or_off),
             :ok <- validate_keyword_opts(up_opts, :invalid_uprobe_options),
             :ok <- validate_uprobe_pid_opt(Keyword.get(up_opts, :pid, -1)) do
          {:ok, {kind, bin_path, sym_or_off, up_opts}}
        end

      {kind, fn_name} when kind in [:fentry, :fexit, :fmod_ret, :lsm] ->
        with :ok <- validate_non_empty_cstr(fn_name, {:invalid_tracing_target, kind, fn_name}) do
          {:ok, {kind, fn_name}}
        end

      {kind, fn_name, tr_opts}
      when kind in [:fentry, :fexit, :fmod_ret, :lsm] and is_list(tr_opts) ->
        with :ok <- validate_non_empty_cstr(fn_name, {:invalid_tracing_target, kind, fn_name}),
             :ok <- validate_keyword_opts(tr_opts, :invalid_tracing_options) do
          {:ok, {kind, fn_name, tr_opts}}
        end

      {:freplace, target_ref, fn_name} ->
        with :ok <- validate_freplace_target_ref(target_ref),
             :ok <- validate_non_empty_cstr(fn_name, {:invalid_freplace_func, fn_name}) do
          {:ok, {:freplace, target_ref, fn_name}}
        end

      {:freplace, target_ref, fn_name, fr_opts} when is_list(fr_opts) ->
        with :ok <- validate_freplace_target_ref(target_ref),
             :ok <- validate_non_empty_cstr(fn_name, {:invalid_freplace_func, fn_name}),
             :ok <- validate_keyword_opts(fr_opts, :invalid_freplace_options) do
          {:ok, {:freplace, target_ref, fn_name, fr_opts}}
        end

      other ->
        {:error, {:invalid_target, other}}
    end
  end

  @doc """
  Parses `/proc/<pid>/cgroup` content and extracts the unified cgroup v2
  relative path from the `0::<rel_path>` line.

  Returns `{:ok, rel_path}` or `{:error, :cgroup_v2_not_found}`.
  """
  @spec parse_proc_cgroup(binary()) :: {:ok, String.t()} | {:error, term()}
  def parse_proc_cgroup(content) when is_binary(content) do
    content
    |> String.split("\n")
    |> Enum.find_value({:error, :cgroup_v2_not_found}, fn raw_line ->
      line = String.trim_trailing(raw_line, "\r")

      case String.split(line, ":", parts: 3) do
        ["0", "", rel_path] when rel_path != "" ->
          if valid_rel_cgroup_path?(rel_path) do
            {:ok, rel_path}
          else
            {:error, {:invalid_cgroup_path, rel_path}}
          end

        _ ->
          nil
      end
    end)
  end

  def parse_proc_cgroup(_other), do: {:error, :cgroup_v2_not_found}

  @doc """
  Joins a relative cgroup v2 path (such as `"/system.slice/app.service"` or `"/"`)
  under `cgroup_root` (default `"/sys/fs/cgroup"`).
  """
  @spec join_cgroup_path(String.t(), String.t()) :: {:ok, String.t()} | {:error, term()}
  def join_cgroup_path(rel_path, cgroup_root \\ @default_cgroup_root)

  def join_cgroup_path(rel_path, cgroup_root)
      when is_binary(rel_path) and is_binary(cgroup_root) do
    trimmed_root = String.trim_trailing(cgroup_root, "/")
    root = if trimmed_root == "", do: "/", else: trimmed_root

    cond do
      rel_path == "" ->
        {:error, {:invalid_cgroup_path, rel_path}}

      not valid_rel_cgroup_path?(rel_path) ->
        {:error, {:invalid_cgroup_path, rel_path}}

      rel_path == "/" ->
        {:ok, root}

      true ->
        rel_clean = String.trim_leading(rel_path, "/")

        if rel_clean == "" do
          {:ok, root}
        else
          {:ok, Path.join(root, rel_clean)}
        end
    end
  end

  def join_cgroup_path(other, _root), do: {:error, {:invalid_cgroup_path, other}}

  @doc """
  Returns `true` if `term` matches a recognized `Refract.Target` tuple or `:none`.
  """
  @spec target?(term()) :: boolean()
  def target?(:none), do: true
  def target?(:auto), do: true
  def target?(:iter), do: true
  def target?({:iter, opts}) when is_list(opts), do: true
  def target?({:xdp, ifspec}) when is_binary(ifspec) or is_integer(ifspec), do: true

  def target?({:xdp, ifspec, opts})
      when (is_binary(ifspec) or is_integer(ifspec)) and is_list(opts),
      do: true

  def target?({:tcx, ifspec, dir})
      when (is_binary(ifspec) or is_integer(ifspec)) and dir in [:ingress, :egress],
      do: true

  def target?({:tcx, ifspec, dir, opts})
      when (is_binary(ifspec) or is_integer(ifspec)) and dir in [:ingress, :egress] and
             is_list(opts),
      do: true

  def target?({:cgroup, path}) when is_binary(path), do: true
  def target?({:systemd, unit}) when is_binary(unit), do: true
  def target?({:pid, pid}) when is_integer(pid), do: true
  def target?({:tracepoint, cat, name}) when is_binary(cat) and is_binary(name), do: true

  def target?({:tracepoint, cat, name, opts})
      when is_binary(cat) and is_binary(name) and is_list(opts),
      do: true

  def target?({:raw_tracepoint, name}) when is_binary(name), do: true
  def target?({:raw_tracepoint, name, opts}) when is_binary(name) and is_list(opts), do: true

  def target?({kind, fn_name})
      when kind in [:kprobe, :kretprobe, :fentry, :fexit, :fmod_ret, :lsm] and
             is_binary(fn_name),
      do: true

  def target?({kind, fn_name, opts})
      when kind in [:kprobe, :kretprobe, :fentry, :fexit, :fmod_ret, :lsm] and
             is_binary(fn_name) and is_list(opts),
      do: true

  def target?({kind, bin_path, sym_or_off})
      when kind in [:uprobe, :uretprobe] and is_binary(bin_path) and
             (is_binary(sym_or_off) or is_integer(sym_or_off)),
      do: true

  def target?({kind, bin_path, sym_or_off, opts})
      when kind in [:uprobe, :uretprobe] and is_binary(bin_path) and
             (is_binary(sym_or_off) or is_integer(sym_or_off)) and is_list(opts),
      do: true

  def target?({:freplace, _target_ref, fn_name}) when is_binary(fn_name), do: true

  def target?({:freplace, _target_ref, fn_name, opts})
      when is_binary(fn_name) and is_list(opts),
      do: true

  def target?(_), do: false

  @doc """
  Returns pre-load `bpf_program__set_attach_target` parameters for targets that
  require setting a BTF or `freplace` target before `bpf_object__load`.

      {:ok, {0, "tcp_v4_connect"}} = Refract.Target.preload_attach_target({:fentry, "tcp_v4_connect"})
      :none = Refract.Target.preload_attach_target({:kprobe, "do_sys_openat2"})
  """
  @spec preload_attach_target(term()) ::
          {:ok, {non_neg_integer(), String.t()}} | :none | {:error, term()}
  def preload_attach_target({kind, fn_name})
      when kind in [:fentry, :fexit, :fmod_ret, :lsm] and is_binary(fn_name) do
    {:ok, {0, fn_name}}
  end

  def preload_attach_target({kind, fn_name, _opts})
      when kind in [:fentry, :fexit, :fmod_ret, :lsm] and is_binary(fn_name) do
    {:ok, {0, fn_name}}
  end

  def preload_attach_target({:freplace, target_ref, fn_name}) when is_binary(fn_name) do
    with {:ok, prog_fd} <- resolve_freplace_prog_fd(target_ref) do
      {:ok, {prog_fd, fn_name}}
    end
  end

  def preload_attach_target({:freplace, target_ref, fn_name, _opts}) when is_binary(fn_name) do
    with {:ok, prog_fd} <- resolve_freplace_prog_fd(target_ref) do
      {:ok, {prog_fd, fn_name}}
    end
  end

  def preload_attach_target(_other), do: :none

  @doc """
  Locates the full mapped path of a shared library loaded by `os_pid` (or `:self`)
  by parsing `/proc/<pid>/maps`.

      {:ok, "/lib/aarch64-linux-gnu/libssl.so.3"} =
        Refract.Target.find_process_library(pid, "libssl.so")
  """
  @spec find_process_library(pos_integer() | :self, String.t() | Regex.t(), keyword()) ::
          {:ok, String.t()} | {:error, term()}
  def find_process_library(os_pid, lib_prefix, opts \\ []) when is_list(opts) do
    with {:ok, pid_segment} <- normalize_proc_pid(os_pid),
         :ok <- validate_lib_matcher(lib_prefix) do
      proc_root = Keyword.get(opts, :proc_root, @default_proc_root)
      read_file = Keyword.get(opts, :read_file, &File.read/1)
      maps_path = Path.join([proc_root, pid_segment, "maps"])

      case read_file.(maps_path) do
        {:ok, content} ->
          case parse_proc_maps_library(content, lib_prefix) do
            {:ok, full_path} -> {:ok, full_path}
            :not_found -> {:error, {:library_not_found, os_pid, lib_prefix}}
          end

        {:error, :enoent} ->
          {:error, {:pid_not_found, os_pid}}

        {:error, reason} ->
          {:error, {:proc_maps_error, os_pid, reason}}
      end
    end
  end

  @doc """
  Parses `/proc/<pid>/maps` text and returns `{:ok, full_path}` for the first
  mapped file whose basename starts with `lib_prefix` (or matches regex), or
  `:not_found`.
  """
  @spec parse_proc_maps_library(binary(), String.t() | Regex.t()) ::
          {:ok, String.t()} | :not_found
  def parse_proc_maps_library(content, lib_prefix) when is_binary(content) do
    content
    |> String.split("\n")
    |> Enum.find_value(:not_found, fn raw_line ->
      case extract_maps_pathname(raw_line) do
        nil ->
          nil

        path ->
          base = Path.basename(path)

          if matches_lib_prefix?(base, lib_prefix) do
            {:ok, path}
          else
            nil
          end
      end
    end)
  end

  @doc """
  Returns `true` if `list` is a non-empty list of attachment targets
  (for example `[{:systemd, "a.service"}, {:systemd, "b.service"}]`).
  """
  @spec target_list?(term()) :: boolean()
  def target_list?([_ | _] = list), do: Enum.all?(list, &target?/1)
  def target_list?(_), do: false

  @doc """
  Returns `true` if `list` is a non-empty keyword list mapping hook names to
  targets (for example `[ingress: {:xdp, "eth0"}, egress: {:cgroup, "/sys/fs/cgroup/app"}]`).
  """
  @spec named_hooks?(term()) :: boolean()
  def named_hooks?([_ | _] = list) do
    Enum.all?(list, fn
      {hook_name, spec} when is_atom(hook_name) -> target?(spec)
      _ -> false
    end)
  end

  def named_hooks?(_), do: false

  @doc """
  Extracts optional `:pids` from a `{:tracepoint, category, name, opts}` target
  tuple, returning `{base_target, pids_or_nil}`.
  """
  @spec extract_pids(t()) :: {t(), [pos_integer()] | pos_integer() | nil}
  def extract_pids({:tracepoint, cat, name, opts}) when is_list(opts) do
    case Keyword.pop(opts, :pids) do
      {nil, _} -> {{:tracepoint, cat, name, opts}, nil}
      {pids, []} -> {{:tracepoint, cat, name}, pids}
      {pids, rest} -> {{:tracepoint, cat, name, rest}, pids}
    end
  end

  def extract_pids(other), do: {other, nil}

  # ==================== Internal Resolvers ====================

  defp resolve_cgroup_path(path, opts) do
    with :ok <- validate_non_empty_cstr(path, {:invalid_cgroup_path, path}),
         :ok <- maybe_verify_cgroup_dir(path, opts) do
      {:ok, {:cgroup, path}}
    end
  end

  defp resolve_systemd_unit(unit, opts) do
    with :ok <- validate_non_empty_cstr(unit, {:invalid_systemd_unit, unit}) do
      cmd_runner = Keyword.get(opts, :cmd_runner, &System.cmd/3)
      cgroup_root = Keyword.get(opts, :cgroup_root, @default_cgroup_root)

      case run_systemctl(cmd_runner, unit) do
        {:ok, ""} ->
          {:error, {:systemd_unit_not_active, unit}}

        {:ok, rel_path} ->
          with {:ok, full_path} <- join_cgroup_path(rel_path, cgroup_root) do
            resolve_cgroup_path(full_path, opts)
          end

        {:error, _} = err ->
          err
      end
    end
  end

  defp run_systemctl(cmd_runner, unit) do
    {out, status} =
      cmd_runner.("systemctl", ["show", "-p", "ControlGroup", "--value", unit],
        stderr_to_stdout: true
      )

    trimmed = String.trim(out)

    if status == 0 do
      {:ok, trimmed}
    else
      {:error, {:systemd_error, unit, status, trimmed}}
    end
  rescue
    e in ErlangError ->
      case e.original do
        :enoent -> {:error, {:systemctl_not_found, unit}}
        other -> {:error, {:systemd_error, unit, other}}
      end
  end

  defp resolve_pid_cgroup(os_pid, opts) when is_integer(os_pid) and os_pid > 0 do
    read_file = Keyword.get(opts, :read_file, &File.read/1)
    proc_root = Keyword.get(opts, :proc_root, @default_proc_root)
    cgroup_root = Keyword.get(opts, :cgroup_root, @default_cgroup_root)
    proc_path = Path.join([proc_root, Integer.to_string(os_pid), "cgroup"])

    case read_file.(proc_path) do
      {:ok, content} ->
        with {:ok, rel_path} <- parse_proc_cgroup(content),
             {:ok, full_path} <- join_cgroup_path(rel_path, cgroup_root) do
          resolve_cgroup_path(full_path, opts)
        end

      {:error, :enoent} ->
        {:error, {:pid_not_found, os_pid}}

      {:error, reason} ->
        {:error, {:proc_cgroup_error, os_pid, reason}}
    end
  end

  defp resolve_pid_cgroup(other, _opts), do: {:error, {:invalid_pid, other}}

  defp maybe_verify_cgroup_dir(path, opts) do
    os_type = Keyword.get(opts, :os_type, :os.type())
    check_exists = Keyword.get(opts, :check_exists, true)

    if os_type == {:unix, :linux} and check_exists do
      dir_exists? = Keyword.get(opts, :dir_exists?, &File.dir?/1)
      path_exists? = Keyword.get(opts, :path_exists?, &File.exists?/1)

      cond do
        dir_exists?.(path) -> :ok
        path_exists?.(path) -> {:error, {:cgroup_not_directory, path}}
        true -> {:error, {:cgroup_not_found, path}}
      end
    else
      :ok
    end
  end

  defp validate_ifspec(idx) when is_integer(idx) and idx > 0, do: :ok

  defp validate_ifspec(name) when is_binary(name) do
    validate_non_empty_cstr(name, {:invalid_interface, name})
  end

  defp validate_ifspec(other), do: {:error, {:invalid_interface, other}}

  defp validate_non_empty_cstr(str, err) when is_binary(str) do
    if byte_size(str) > 0 and :binary.match(str, <<0>>) == :nomatch do
      :ok
    else
      {:error, err}
    end
  end

  defp validate_non_empty_cstr(_other, err), do: {:error, err}

  defp validate_keyword_opts(opts, err_tag) do
    if Keyword.keyword?(opts), do: :ok, else: {:error, {err_tag, opts}}
  end

  defp valid_rel_cgroup_path?(path) when is_binary(path) do
    byte_size(path) > 0 and
      :binary.match(path, <<0>>) == :nomatch and
      not Enum.any?(String.split(path, "/"), &(&1 == ".."))
  end

  defp validate_uprobe_sym_or_off(off) when is_integer(off) and off >= 0, do: :ok

  defp validate_uprobe_sym_or_off(sym) when is_binary(sym) do
    validate_non_empty_cstr(sym, {:invalid_uprobe_symbol, sym})
  end

  defp validate_uprobe_sym_or_off(other), do: {:error, {:invalid_uprobe_symbol, other}}

  defp validate_uprobe_pid_opt(:self), do: :ok
  defp validate_uprobe_pid_opt(pid) when is_integer(pid) and pid >= -1, do: :ok
  defp validate_uprobe_pid_opt(other), do: {:error, {:invalid_uprobe_pid, other}}

  defp validate_freplace_target_ref(fd) when is_integer(fd) and fd > 0, do: :ok

  defp validate_freplace_target_ref({obj, prog}) when is_reference(obj) and is_binary(prog),
    do: :ok

  defp validate_freplace_target_ref({srv, prog})
       when (is_pid(srv) or is_atom(srv)) and (is_atom(prog) or is_binary(prog)),
       do: :ok

  defp validate_freplace_target_ref(srv) when is_pid(srv), do: :ok
  defp validate_freplace_target_ref(other), do: {:error, {:invalid_freplace_target, other}}

  defp resolve_freplace_prog_fd(fd) when is_integer(fd) and fd > 0, do: {:ok, fd}

  defp resolve_freplace_prog_fd({obj, prog_name})
       when is_reference(obj) and is_binary(prog_name) do
    Native.prog_fd(obj, prog_name)
  end

  defp resolve_freplace_prog_fd({server, prog_or_hook})
       when (is_pid(server) or is_atom(server)) and
              (is_atom(prog_or_hook) or is_binary(prog_or_hook)) do
    Refract.Server.prog_fd(server, prog_or_hook)
  end

  defp resolve_freplace_prog_fd(server) when is_pid(server) do
    Refract.Server.prog_fd(server, nil)
  end

  defp resolve_freplace_prog_fd(other), do: {:error, {:invalid_freplace_target, other}}

  defp normalize_proc_pid(:self), do: {:ok, "self"}
  defp normalize_proc_pid(pid) when is_integer(pid) and pid > 0, do: {:ok, Integer.to_string(pid)}
  defp normalize_proc_pid(other), do: {:error, {:invalid_pid, other}}

  defp validate_lib_matcher(prefix) when is_binary(prefix) and byte_size(prefix) > 0, do: :ok
  defp validate_lib_matcher(%Regex{}), do: :ok
  defp validate_lib_matcher(other), do: {:error, {:invalid_library_prefix, other}}

  defp extract_maps_pathname(raw_line) do
    line = String.trim_trailing(raw_line, "\r")

    case String.split(line, ~r/\s+/, parts: 6, trim: true) do
      [_addr, _perms, _off, _dev, _inode, pathname] ->
        if String.starts_with?(pathname, "/") and not String.ends_with?(pathname, " (deleted)") do
          pathname
        else
          nil
        end

      _ ->
        nil
    end
  end

  defp matches_lib_prefix?(base, prefix) when is_binary(prefix) do
    String.starts_with?(base, prefix)
  end

  defp matches_lib_prefix?(base, %Regex{} = rx) do
    Regex.match?(rx, base)
  end
end
