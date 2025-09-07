defmodule Refract.RingBuf do
  @moduledoc """
  Zero-polling `BPF_MAP_TYPE_RINGBUF` consumer backed by `ring_buffer__epoll_fd`
  and BEAM `enif_select`.
  """

  alias Refract.Native

  @doc """
  Opens a kernel ring buffer map from a loaded eBPF object.
  """
  def open(object, map_name) when is_binary(map_name) do
    Native.ringbuf_open(object, map_name)
  end

  @doc """
  Returns the duplicated map file descriptor owned by this ring buffer handle.
  """
  def map_fd(ringbuf) do
    Native.ringbuf_map_fd(ringbuf)
  end

  @doc """
  Arms BEAM `enif_select` readiness notification on the ring buffer's epoll FD.

  When kernel events arrive, the calling process receives
  `{:select, ringbuf, ref, :ready_input}`.
  """
  def select(ringbuf, ref) do
    Native.ringbuf_select(ringbuf, ref)
  end

  @doc """
  Drains all currently available samples from the ring buffer without blocking.
  """
  def consume(ringbuf) do
    Native.ringbuf_consume(ringbuf)
  end

  @doc """
  Stops `enif_select` registration and releases the underlying ring buffer.
  """
  def close(ringbuf) do
    Native.ringbuf_close(ringbuf)
  end
end
