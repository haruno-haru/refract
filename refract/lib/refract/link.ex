defmodule Refract.Link do
  @moduledoc """
  Attachment, atomic program hot-swap, introspection, and teardown of kernel
  `bpf_link` resources.
  """

  alias Refract.Native
  alias Refract.Target

  @doc """
  Attaches a loaded program according to an attach specification:

    * `:none` -> `{:ok, nil}`
    * `{:xdp, ifname_or_index}`
    * `{:xdp, ifname_or_index, opts}`
    * `{:tcx, ifname_or_index, :ingress | :egress}`
    * `{:tcx, ifname_or_index, :ingress | :egress, opts}`
    * `{:cgroup, cgroup_path}`
    * `{:systemd, unit_name}` (resolves unified cgroup v2 path)
    * `{:pid, os_pid}` (resolves unified cgroup v2 path from `/proc/<pid>/cgroup`)
    * `{:tracepoint, category, name}`
    * `{:tracepoint, category, name, opts}`
  """
  def attach(_object, _prog_name, :none), do: {:ok, nil}

  def attach(object, prog_name, {:xdp, ifspec}) do
    attach_xdp(object, prog_name, ifspec)
  end

  def attach(object, prog_name, {:xdp, ifspec, opts}) when is_list(opts) do
    attach_xdp(object, prog_name, ifspec, opts)
  end

  def attach(object, prog_name, {:tcx, ifspec, direction})
      when direction in [:ingress, :egress] do
    attach_tcx(object, prog_name, ifspec, direction)
  end

  def attach(object, prog_name, {:tcx, ifspec, direction, opts})
      when direction in [:ingress, :egress] and is_list(opts) do
    attach_tcx(object, prog_name, ifspec, direction, opts)
  end

  def attach(object, prog_name, {:cgroup, cgroup_path}) when is_binary(cgroup_path) do
    attach_cgroup(object, prog_name, cgroup_path)
  end

  def attach(object, prog_name, {:systemd, _unit} = target) do
    with {:ok, {:cgroup, cgroup_path}} <- Target.resolve(target) do
      attach_cgroup(object, prog_name, cgroup_path)
    end
  end

  def attach(object, prog_name, {:pid, _os_pid} = target) do
    with {:ok, {:cgroup, cgroup_path}} <- Target.resolve(target) do
      attach_cgroup(object, prog_name, cgroup_path)
    end
  end

  def attach(object, prog_name, {:tracepoint, category, name}) do
    attach_tracepoint(object, prog_name, category, name)
  end

  def attach(object, prog_name, {:tracepoint, category, name, opts}) when is_list(opts) do
    attach_tracepoint(object, prog_name, category, name)
  end

  @doc """
  Attaches an XDP program to a network interface given by name or ifindex.
  """
  def attach_xdp(object, prog_name, ifname_or_index) when is_binary(prog_name) do
    with {:ok, ifindex} <- resolve_ifindex(ifname_or_index) do
      Native.attach_xdp(object, prog_name, ifindex)
    end
  end

  @doc """
  Attaches an XDP program with explicit attachment mode and exclusivity guard.

  Options:
    * `:mode` - `:auto` (default: try `:native` `XDP_FLAGS_DRV_MODE`, falling
      back to `:generic` `XDP_FLAGS_SKB_MODE` on `:eopnotsupp` / `:enotsup` /
      `:einval`), `:native`, `:generic`, or `:hw`
    * `:exclusive` - `true` (default) returns `{:error, {:xdp_busy, message}}`
      when another XDP program is already attached on `ifindex` instead of
      silently clobbering it; `false` returns the underlying kernel error
  """
  def attach_xdp(object, prog_name, ifname_or_index, opts)
      when is_binary(prog_name) and is_list(opts) do
    with {:ok, _validated} <- validate_xdp_opts(opts),
         {:ok, ifindex} <- resolve_ifindex(ifname_or_index) do
      attach_xdp_with_runner(ifindex, opts, fn mode ->
        Native.attach_xdp_opts(object, prog_name, ifindex, mode)
      end)
    end
  end

  @doc """
  Executes the XDP mode fallback and exclusivity policy against a supplied
  `attach_fn.(mode)` callback.
  """
  def attach_xdp_with_runner(ifindex, opts, attach_fn)
      when is_integer(ifindex) and ifindex > 0 and is_list(opts) and is_function(attach_fn, 1) do
    with {:ok, %{mode: mode, exclusive: exclusive}} <- validate_xdp_opts(opts) do
      case mode do
        :auto ->
          case attach_fn.(:native) do
            {:ok, _link} = ok ->
              ok

            {:error, reason} when reason in [:eopnotsupp, :enotsup, :einval] ->
              attach_fn.(:generic) |> map_xdp_result(ifindex, exclusive)

            other ->
              map_xdp_result(other, ifindex, exclusive)
          end

        explicit_mode ->
          attach_fn.(explicit_mode) |> map_xdp_result(ifindex, exclusive)
      end
    end
  end

  @doc """
  Attaches a TCX program (`:ingress` or `:egress`) to a network interface given
  by name or ifindex.
  """
  def attach_tcx(object, prog_name, ifname_or_index, direction)
      when is_binary(prog_name) and direction in [:ingress, :egress] do
    with {:ok, ifindex} <- resolve_ifindex(ifname_or_index) do
      Native.attach_tcx(object, prog_name, ifindex, direction)
    end
  end

  @doc """
  Attaches a TCX program (`:ingress` or `:egress`) with explicit chain ordering
  options.

  Options:
    * `:position` - `:last` (default), `:first`, `{:before, link_or_fd}`, or
      `{:after, link_or_fd}`
  """
  def attach_tcx(object, prog_name, ifname_or_index, direction, opts)
      when is_binary(prog_name) and direction in [:ingress, :egress] and is_list(opts) do
    with {:ok, {position_atom, relative}} <- normalize_tcx_opts(opts),
         {:ok, ifindex} <- resolve_ifindex(ifname_or_index) do
      Native.attach_tcx_opts(object, prog_name, ifindex, direction, position_atom, relative)
    end
  end

  @doc """
  Validates and normalizes `attach_tcx/5` options into `{:ok, {pos_atom, rel}}`.
  """
  def normalize_tcx_opts(opts) when is_list(opts) do
    case check_allowed_keys(opts, [:position], :invalid_tcx_option) do
      :ok ->
        case Keyword.get(opts, :position, :last) do
          :first ->
            {:ok, {:first, nil}}

          :last ->
            {:ok, {:last, nil}}

          {:before, rel} when is_reference(rel) or (is_integer(rel) and rel > 0) ->
            {:ok, {:before, rel}}

          {:after, rel} when is_reference(rel) or (is_integer(rel) and rel > 0) ->
            {:ok, {:after, rel}}

          other ->
            {:error, {:invalid_tcx_position, other}}
        end

      {:error, _} = err ->
        err
    end
  end

  @doc """
  Attaches a tracepoint program to `<category>/<name>`.
  """
  def attach_tracepoint(object, prog_name, category, name)
      when is_binary(prog_name) and is_binary(category) and is_binary(name) do
    Native.attach_tracepoint(object, prog_name, category, name)
  end

  @doc """
  Attaches a cgroup eBPF program (`cgroup_skb/ingress`, `cgroup_skb/egress`,
  etc.) to a Linux cgroup v2 directory path via `bpf_program__attach_cgroup`.
  """
  def attach_cgroup(object, prog_name, cgroup_path)
      when is_binary(prog_name) and is_binary(cgroup_path) do
    if byte_size(cgroup_path) == 0 or :binary.match(cgroup_path, <<0>>) != :nomatch do
      {:error, {:invalid_cgroup_path, cgroup_path}}
    else
      Native.attach_cgroup(object, prog_name, cgroup_path)
    end
  end

  @doc """
  Atomically replaces the program attached to an active `bpf_link` via
  `BPF_LINK_UPDATE`.
  """
  def update_program(link, object, prog_name) when is_binary(prog_name) do
    Native.link_update_program(link, object, prog_name)
  end

  @doc """
  Destroys a `bpf_link` resource handle via `bpf_link__destroy`.

  For unpinned links this detaches the program from the kernel hook. For links
  pinned in `/sys/fs/bpf/`, only the userspace file descriptor is closed while
  the pinned kernel link remains active until unpinned.
  """
  def destroy(link) do
    Native.link_destroy(link)
  end

  @doc """
  Pins a `bpf_link` to `path` under `/sys/fs/bpf/` via `bpf_link__pin`.
  """
  def pin(link, path) when is_binary(path) do
    Native.link_pin(link, path)
  end

  @doc """
  Unpins a previously pinned `bpf_link` using its recorded pin path.
  """
  def unpin(link) do
    Native.link_unpin(link, nil)
  end

  @doc """
  Unpins a `bpf_link` from `path` under `/sys/fs/bpf/` via `bpf_link__unpin`.
  """
  def unpin(link, path) when is_binary(path) do
    Native.link_unpin(link, path)
  end

  @doc """
  Opens an existing pinned `bpf_link` from `path` via `bpf_link__open` and
  returns an RAII link resource handle.
  """
  def open_pinned(path) when is_binary(path) do
    Native.link_open_pinned(path)
  end

  @doc """
  Returns `{:ok, pin_path | nil}` for a link handle.
  """
  def pin_path(link) do
    Native.link_pin_path(link)
  end

  @doc """
  Returns kernel metadata (`id`, `type`, `type_id`, `prog_id`) for a link.
  """
  def info(link) do
    Native.link_info(link)
  end

  @doc """
  Returns kernel metadata for a link by its kernel link ID.
  """
  def info_by_id(id) when is_integer(id) and id >= 0 do
    Native.link_info_by_id(id)
  end

  @doc """
  Resolves a Linux network interface name to its positive integer ifindex.
  """
  def if_nametoindex(ifname) when is_binary(ifname) do
    Native.if_nametoindex(ifname)
  end

  defp resolve_ifindex(idx) when is_integer(idx) and idx > 0, do: {:ok, idx}
  defp resolve_ifindex(name) when is_binary(name), do: Native.if_nametoindex(name)

  defp validate_xdp_opts(opts) do
    with :ok <- check_allowed_keys(opts, [:mode, :exclusive], :invalid_xdp_option),
         {:ok, mode} <- validate_xdp_mode(Keyword.get(opts, :mode, :auto)),
         {:ok, exclusive} <- validate_xdp_exclusive(Keyword.get(opts, :exclusive, true)) do
      {:ok, %{mode: mode, exclusive: exclusive}}
    end
  end

  defp validate_xdp_mode(mode) when mode in [:auto, :native, :generic, :hw], do: {:ok, mode}
  defp validate_xdp_mode(other), do: {:error, {:invalid_xdp_mode, other}}

  defp validate_xdp_exclusive(val) when is_boolean(val), do: {:ok, val}
  defp validate_xdp_exclusive(other), do: {:error, {:invalid_xdp_exclusive, other}}

  defp map_xdp_result({:error, reason}, ifindex, true) when reason in [:ebusy, :eexist] do
    {:error, {:xdp_busy, "another XDP program is already attached on ifindex #{ifindex}"}}
  end

  defp map_xdp_result(other, _ifindex, _exclusive), do: other

  defp check_allowed_keys(opts, allowed, err_tag) do
    case Enum.find(opts, fn
           {k, _v} -> k not in allowed
           _ -> true
         end) do
      nil -> :ok
      {bad_key, _} -> {:error, {err_tag, bad_key}}
      bad -> {:error, {err_tag, bad}}
    end
  end
end
