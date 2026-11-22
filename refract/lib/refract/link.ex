defmodule Refract.Link do
  @moduledoc """
  Attachment, atomic program hot-swap, iterator reads, introspection, and
  teardown of kernel `bpf_link` resources.

      {:ok, link} = Refract.Link.attach_auto(obj, "on_tcp_connect")
      {:ok, link} = Refract.Link.attach_uprobe(obj, "on_ssl_write", libssl, "SSL_write")
      {:ok, data} = Refract.Link.read_iter(iter_link)
  """

  alias Refract.Native
  alias Refract.Target

  @default_iter_max_bytes 4 * 1024 * 1024
  @max_iter_max_bytes 64 * 1024 * 1024
  @atomic_updatable_link_types [:xdp, :tcx, :cgroup, :netkit, :netns, :sockmap]

  @doc """
  Returns `true` if `link_type` supports atomic in-place `BPF_LINK_UPDATE` in
  the Linux kernel (`:xdp`, `:tcx`, `:cgroup`, `:netkit`, `:netns`, `:sockmap`).

      true = Refract.Link.supports_atomic_update?(:tcx)
      false = Refract.Link.supports_atomic_update?(:perf_event)
      false = Refract.Link.supports_atomic_update?(:tracing)
  """
  @spec supports_atomic_update?(atom()) :: boolean()
  def supports_atomic_update?(link_type) when is_atom(link_type) do
    link_type in @atomic_updatable_link_types
  end

  def supports_atomic_update?(_), do: false

  @doc """
  Attaches a loaded program according to a `Refract.Target` specification.
  """
  def attach(_object, _prog_name, :none), do: {:ok, nil}

  def attach(object, prog_name, :auto) do
    attach_auto(object, prog_name)
  end

  def attach(object, prog_name, :iter) do
    attach_auto(object, prog_name)
  end

  def attach(object, prog_name, {:iter, opts}) when is_list(opts) do
    attach_auto(object, prog_name)
  end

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

  def attach(object, prog_name, {:raw_tracepoint, name}) do
    attach_raw_tracepoint(object, prog_name, name)
  end

  def attach(object, prog_name, {:raw_tracepoint, name, opts}) when is_list(opts) do
    attach_raw_tracepoint(object, prog_name, name)
  end

  def attach(object, prog_name, {:kprobe, func_name}) do
    attach_kprobe(object, prog_name, func_name, [])
  end

  def attach(object, prog_name, {:kprobe, func_name, opts}) when is_list(opts) do
    attach_kprobe(object, prog_name, func_name, opts)
  end

  def attach(object, prog_name, {:kretprobe, func_name}) do
    attach_kprobe(object, prog_name, func_name, retprobe: true)
  end

  def attach(object, prog_name, {:kretprobe, func_name, opts}) when is_list(opts) do
    attach_kprobe(object, prog_name, func_name, Keyword.put(opts, :retprobe, true))
  end

  def attach(object, prog_name, {:uprobe, bin_path, sym_or_off}) do
    attach_uprobe(object, prog_name, bin_path, sym_or_off, [])
  end

  def attach(object, prog_name, {:uprobe, bin_path, sym_or_off, opts}) when is_list(opts) do
    attach_uprobe(object, prog_name, bin_path, sym_or_off, opts)
  end

  def attach(object, prog_name, {:uretprobe, bin_path, sym_or_off}) do
    attach_uprobe(object, prog_name, bin_path, sym_or_off, retprobe: true)
  end

  def attach(object, prog_name, {:uretprobe, bin_path, sym_or_off, opts}) when is_list(opts) do
    attach_uprobe(object, prog_name, bin_path, sym_or_off, Keyword.put(opts, :retprobe, true))
  end

  def attach(object, prog_name, {kind, _fn_name})
      when kind in [:fentry, :fexit, :fmod_ret, :lsm] do
    attach_auto(object, prog_name)
  end

  def attach(object, prog_name, {kind, _fn_name, opts})
      when kind in [:fentry, :fexit, :fmod_ret, :lsm] and is_list(opts) do
    attach_auto(object, prog_name)
  end

  def attach(object, prog_name, {:freplace, _target_ref, _fn_name}) do
    attach_auto(object, prog_name)
  end

  def attach(object, prog_name, {:freplace, _target_ref, _fn_name, opts}) when is_list(opts) do
    attach_auto(object, prog_name)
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
  Auto-attaches a loaded program via `bpf_program__attach` using its ELF
  section declaration (`kprobe/`, `kretprobe/`, `uprobe/`, `fentry/`, `fexit/`,
  `fmod_ret/`, `lsm/`, `tracepoint/`, `raw_tp/`, `tp_btf/`, `iter/`, `freplace/`).

      {:ok, link} = Refract.Link.attach_auto(obj, "on_tcp_connect")
  """
  def attach_auto(object, prog_name) when is_binary(prog_name) do
    Native.attach_auto(object, prog_name)
  end

  @doc """
  Attaches a kprobe or kretprobe program to kernel symbol `func_name`.

      {:ok, link} = Refract.Link.attach_kprobe(obj, "kp_open", "do_sys_openat2")
      {:ok, link} = Refract.Link.attach_kprobe(obj, "krp_open", "do_sys_openat2", retprobe: true)

  Options:
    * `:retprobe` - boolean (default `false`)
    * `:offset` - non-negative integer byte offset into `func_name` (default `0`)
    * `:bpf_cookie` - non-negative 64-bit integer cookie (default `0`)
  """
  def attach_kprobe(object, prog_name, func_name, opts \\ [])
      when is_binary(prog_name) and is_binary(func_name) and is_list(opts) do
    with :ok <- validate_non_empty_cstr(func_name, {:invalid_kprobe_target, func_name}),
         {:ok, opts_map} <- normalize_kprobe_opts(opts) do
      Native.attach_kprobe(object, prog_name, func_name, opts_map)
    end
  end

  @doc """
  Attaches a uprobe or uretprobe program to `binary_path` at ELF symbol name
  or byte offset `sym_or_off`.

      {:ok, link} = Refract.Link.attach_uprobe(obj, "up_ssl", "/lib/libssl.so.3", "SSL_write")
      {:ok, link} = Refract.Link.attach_uprobe(obj, "up_fn", "/usr/bin/app", 0x1234, pid: 4321)

  Options:
    * `:pid` - `-1` (all processes, default), `:self` (`0`), or OS PID `> 0`
    * `:retprobe` - boolean (default `false`)
    * `:func_offset` - additional byte offset when `sym_or_off` is a symbol name (default `0`)
    * `:ref_ctr_offset` - optional USDT semaphore offset (default `0`)
    * `:bpf_cookie` - non-negative 64-bit integer cookie (default `0`)
  """
  def attach_uprobe(object, prog_name, binary_path, sym_or_off, opts \\ [])
      when is_binary(prog_name) and is_binary(binary_path) and is_list(opts) do
    with :ok <- validate_non_empty_cstr(binary_path, {:invalid_uprobe_binary, binary_path}),
         {:ok, {pid, opts_map}} <- normalize_uprobe_opts(sym_or_off, opts) do
      Native.attach_uprobe(object, prog_name, pid, binary_path, opts_map)
    end
  end

  @doc """
  Attaches a raw tracepoint program to `tp_name` via
  `bpf_program__attach_raw_tracepoint`.

      {:ok, link} = Refract.Link.attach_raw_tracepoint(obj, "rtp_sched", "sched_switch")
  """
  def attach_raw_tracepoint(object, prog_name, tp_name)
      when is_binary(prog_name) and is_binary(tp_name) do
    with :ok <- validate_non_empty_cstr(tp_name, {:invalid_raw_tracepoint_name, tp_name}) do
      Native.attach_raw_tracepoint(object, prog_name, tp_name)
    end
  end

  @doc """
  Configures a program's attach target prior to `bpf_object__load` via
  `bpf_program__set_attach_target`.

  Pass `target_prog_fd = 0` for kernel BTF hooks (`fentry`, `fexit`,
  `fmod_ret`, `lsm`) or a positive target program FD for `freplace`.

      :ok = Refract.Link.set_attach_target(obj, "my_fentry", 0, "tcp_v4_connect")
  """
  def set_attach_target(object, prog_name, target_prog_fd, attach_func_name)
      when is_binary(prog_name) and is_integer(target_prog_fd) and target_prog_fd >= 0 and
             is_binary(attach_func_name) do
    with :ok <-
           validate_non_empty_cstr(attach_func_name, {:invalid_attach_func, attach_func_name}) do
      Native.prog_set_attach_target(object, prog_name, target_prog_fd, attach_func_name)
    end
  end

  @doc """
  Creates a BPF iterator stream (`bpf_iter_create`) on an attached `iter` link
  and reads up to `:max_bytes` (default `4 MiB`, max `64 MiB`).

      {:ok, output_bin} = Refract.Link.read_iter(iter_link, max_bytes: 1_048_576)
  """
  def read_iter(link, opts \\ []) when is_list(opts) do
    with {:ok, max_bytes} <- normalize_iter_opts(opts) do
      Native.link_read_iter(link, max_bytes)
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

  defp validate_non_empty_cstr(str, err) when is_binary(str) do
    if byte_size(str) > 0 and :binary.match(str, <<0>>) == :nomatch do
      :ok
    else
      {:error, err}
    end
  end

  defp normalize_kprobe_opts(opts) do
    with :ok <-
           check_allowed_keys(opts, [:retprobe, :offset, :bpf_cookie], :invalid_kprobe_option),
         retprobe = Keyword.get(opts, :retprobe, false),
         true <- is_boolean(retprobe) || {:error, {:invalid_kprobe_option, :retprobe}},
         offset = Keyword.get(opts, :offset, 0),
         true <-
           (is_integer(offset) and offset >= 0) || {:error, {:invalid_kprobe_option, :offset}},
         cookie = Keyword.get(opts, :bpf_cookie, 0),
         true <-
           (is_integer(cookie) and cookie >= 0) || {:error, {:invalid_kprobe_option, :bpf_cookie}} do
      {:ok, %{retprobe: retprobe, offset: offset, bpf_cookie: cookie}}
    else
      {:error, _} = err -> err
    end
  end

  defp normalize_uprobe_opts(sym_or_off, opts) do
    allowed = [:pid, :retprobe, :func_offset, :ref_ctr_offset, :bpf_cookie]

    with :ok <- check_allowed_keys(opts, allowed, :invalid_uprobe_option),
         {:ok, pid} <- normalize_uprobe_pid(Keyword.get(opts, :pid, -1)),
         {:ok, func_name, func_offset} <- normalize_uprobe_sym_or_off(sym_or_off, opts),
         retprobe = Keyword.get(opts, :retprobe, false),
         true <- is_boolean(retprobe) || {:error, {:invalid_uprobe_option, :retprobe}},
         ref_ctr = Keyword.get(opts, :ref_ctr_offset, 0),
         true <-
           (is_integer(ref_ctr) and ref_ctr >= 0) ||
             {:error, {:invalid_uprobe_option, :ref_ctr_offset}},
         cookie = Keyword.get(opts, :bpf_cookie, 0),
         true <-
           (is_integer(cookie) and cookie >= 0) || {:error, {:invalid_uprobe_option, :bpf_cookie}} do
      map = %{
        retprobe: retprobe,
        func_name: func_name,
        func_offset: func_offset,
        ref_ctr_offset: ref_ctr,
        bpf_cookie: cookie
      }

      {:ok, {pid, map}}
    else
      {:error, _} = err -> err
    end
  end

  defp normalize_uprobe_pid(:self), do: {:ok, 0}
  defp normalize_uprobe_pid(pid) when is_integer(pid) and pid >= -1, do: {:ok, pid}
  defp normalize_uprobe_pid(other), do: {:error, {:invalid_uprobe_pid, other}}

  defp normalize_uprobe_sym_or_off(sym, opts) when is_binary(sym) do
    with :ok <- validate_non_empty_cstr(sym, {:invalid_uprobe_symbol, sym}) do
      extra_off = Keyword.get(opts, :func_offset, 0)

      if is_integer(extra_off) and extra_off >= 0 do
        {:ok, sym, extra_off}
      else
        {:error, {:invalid_uprobe_option, :func_offset}}
      end
    end
  end

  defp normalize_uprobe_sym_or_off(off, opts) when is_integer(off) and off >= 0 do
    if Keyword.has_key?(opts, :func_offset) do
      {:error, {:invalid_uprobe_option, :func_offset}}
    else
      {:ok, nil, off}
    end
  end

  defp normalize_uprobe_sym_or_off(other, _opts), do: {:error, {:invalid_uprobe_symbol, other}}

  defp normalize_iter_opts(opts) do
    with :ok <- check_allowed_keys(opts, [:max_bytes], :invalid_iter_option) do
      max_bytes = Keyword.get(opts, :max_bytes, @default_iter_max_bytes)

      if is_integer(max_bytes) and max_bytes >= 1 and max_bytes <= @max_iter_max_bytes do
        {:ok, max_bytes}
      else
        {:error, {:invalid_iter_max_bytes, max_bytes}}
      end
    end
  end
end
