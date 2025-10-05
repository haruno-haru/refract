defmodule Refract.Link do
  @moduledoc """
  Attachment, atomic program hot-swap, introspection, and teardown of kernel
  `bpf_link` resources.
  """

  alias Refract.Native

  @doc """
  Attaches a loaded program according to an attach specification:

    * `:none` -> `{:ok, nil}`
    * `{:xdp, ifname_or_index}`
    * `{:tcx, ifname_or_index, :ingress | :egress}`
    * `{:tracepoint, category, name}`
  """
  def attach(_object, _prog_name, :none), do: {:ok, nil}

  def attach(object, prog_name, {:xdp, ifspec}) do
    attach_xdp(object, prog_name, ifspec)
  end

  def attach(object, prog_name, {:tcx, ifspec, direction})
      when direction in [:ingress, :egress] do
    attach_tcx(object, prog_name, ifspec, direction)
  end

  def attach(object, prog_name, {:tracepoint, category, name}) do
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
  Attaches a tracepoint program to `<category>/<name>`.
  """
  def attach_tracepoint(object, prog_name, category, name)
      when is_binary(prog_name) and is_binary(category) and is_binary(name) do
    Native.attach_tracepoint(object, prog_name, category, name)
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
end
