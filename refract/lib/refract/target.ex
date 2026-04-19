defmodule Refract.Target do
  @moduledoc """
  Ergonomic target validation and resolution for `Refract` kernel attachments.

  Keeps policy modules decoupled from runtime deployment targets by translating
  high-level attachment targets into concrete kernel attach specifications:

    * `:none` - load without attaching
    * `{:xdp, ifname_or_index}` / `{:xdp, ifname_or_index, opts}`
    * `{:tcx, ifname_or_index, :ingress | :egress}` / with `opts`
    * `{:cgroup, path}` - direct Linux cgroup v2 directory path
    * `{:systemd, unit_name}` - resolves a systemd unit's unified cgroup v2 path
    * `{:pid, os_pid}` - resolves an OS PID's unified cgroup v2 path from `/proc/<pid>/cgroup`
    * `{:tracepoint, category, name}` / `{:tracepoint, category, name, opts}`
  """

  @default_cgroup_root "/sys/fs/cgroup"
  @default_proc_root "/proc"

  @type ifspec :: String.t() | pos_integer()
  @type direction :: :ingress | :egress

  @type t ::
          :none
          | {:xdp, ifspec()}
          | {:xdp, ifspec(), keyword()}
          | {:tcx, ifspec(), direction()}
          | {:tcx, ifspec(), direction(), keyword()}
          | {:cgroup, String.t()}
          | {:systemd, String.t()}
          | {:pid, pos_integer()}
          | {:tracepoint, String.t(), String.t()}
          | {:tracepoint, String.t(), String.t(), keyword()}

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

  def target?(_), do: false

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
end
