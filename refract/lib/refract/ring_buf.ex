defmodule Refract.RingBuf do
  @moduledoc """
  Zero-polling `BPF_MAP_TYPE_RINGBUF` consumer backed by `ring_buffer__epoll_fd`
  and BEAM `enif_select`.

  Supports bounded list draining (`consume/2`) and single-allocation packed
  binary draining (`consume_packed/2`) with zero-copy pure-Elixir decoders
  (`decode_packed/1`, `fold_packed/3`).
  """

  alias Refract.Native

  @default_max_events 512
  @default_packed_max_events 1024
  @default_packed_max_bytes 262_144

  @doc """
  Opens a kernel ring buffer from an already-opened pinned map handle.
  """
  def open(pinned_map) do
    Native.ringbuf_open_pinned(pinned_map)
  end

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
  Drains up to `:max_events` (default `512`) currently available samples from
  the ring buffer without blocking.

  Returns `{:ok, events, has_more}` where `has_more` is `true` when the event
  bound was reached and callers should yield before draining further.
  """
  def consume(ringbuf, opts \\ []) when is_list(opts) do
    max_events = Keyword.get(opts, :max_events, @default_max_events)

    if is_integer(max_events) and max_events > 0 do
      Native.ringbuf_consume(ringbuf, max_events)
    else
      raise ArgumentError,
            "expected :max_events to be a positive integer, got: #{inspect(max_events)}"
    end
  end

  @doc """
  Drains up to `:max_events` (default `1024`) or `:max_bytes` (default `262_144`)
  samples into a single contiguous little-endian length-prefixed binary:

      <<len::little-unsigned-32, payload::binary-size(len), ...>>

  Returns `{:ok, count, packed_binary, has_more}`.
  """
  def consume_packed(ringbuf, opts \\ []) when is_list(opts) do
    max_events = Keyword.get(opts, :max_events, @default_packed_max_events)
    max_bytes = Keyword.get(opts, :max_bytes, @default_packed_max_bytes)

    cond do
      not (is_integer(max_events) and max_events > 0) ->
        raise ArgumentError,
              "expected :max_events to be a positive integer, got: #{inspect(max_events)}"

      not (is_integer(max_bytes) and max_bytes > 0) ->
        raise ArgumentError,
              "expected :max_bytes to be a positive integer, got: #{inspect(max_bytes)}"

      true ->
        Native.ringbuf_consume_packed(ringbuf, max_events, max_bytes)
    end
  end

  @doc """
  Decodes a packed ring buffer binary into a list of zero-copy sub-binaries.
  """
  def decode_packed(packed_bin) when is_binary(packed_bin) do
    do_decode_packed(packed_bin, [])
  end

  defp do_decode_packed(<<>>, acc), do: Enum.reverse(acc)

  defp do_decode_packed(
         <<len::little-unsigned-32, payload::binary-size(len), rest::binary>>,
         acc
       ) do
    do_decode_packed(rest, [payload | acc])
  end

  defp do_decode_packed(_malformed, _acc) do
    raise ArgumentError, "malformed packed ring buffer binary"
  end

  @doc """
  Folds over a packed ring buffer binary without allocating an intermediate list.
  """
  def fold_packed(<<>>, acc, fun) when is_function(fun, 2), do: acc

  def fold_packed(
        <<len::little-unsigned-32, payload::binary-size(len), rest::binary>>,
        acc,
        fun
      )
      when is_function(fun, 2) do
    fold_packed(rest, fun.(payload, acc), fun)
  end

  def fold_packed(bin, _acc, fun) when is_binary(bin) and is_function(fun, 2) do
    raise ArgumentError, "malformed packed ring buffer binary"
  end

  @doc """
  Stops `enif_select` registration and releases the underlying ring buffer.
  """
  def close(ringbuf) do
    Native.ringbuf_close(ringbuf)
  end
end
