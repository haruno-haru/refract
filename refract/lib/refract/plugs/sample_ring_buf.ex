defmodule Refract.Plugs.SampleRingBuf do
  @moduledoc """
  Emits a compact 16-byte packed event into a declared RingBuf `stream`:

      <<plug_id::16-little, action::16-little, ipv4_src::32-big,
        ipv4_dst::32-big, sport::16-big, dport::16-big>>

  Whenever `bpf_ringbuf_reserve` returns `NULL`, the compiler automatically
  increments the hidden `"__refract_rb_drops_<stream>"` `PERCPU_ARRAY` counter
  so RingBuf drops are never silent.

  Options:
    * `:stream` / `:map` - target RingBuf stream atom (required)
    * `:action` - action tag recorded in event (default `:cont`)
    * `:every` - emit 1 out of every `N` packets (`>= 1`, default `1`)
    * `:ringbuf_kb` - optional RingBuf size in KiB when auto-declaring maps
  """

  use Refract.Plug

  alias Refract.IR

  @impl Refract.Plug
  def init(opts) when is_list(opts) do
    stream = Keyword.get(opts, :stream) || Keyword.get(opts, :map)

    if is_nil(stream) do
      raise ArgumentError, "Refract.Plugs.SampleRingBuf requires :stream option"
    end

    %{
      stream: stream,
      action: Keyword.get(opts, :action, :cont),
      every: Keyword.get(opts, :every, 1),
      ringbuf_kb: Keyword.get(opts, :ringbuf_kb)
    }
  end

  @impl Refract.Plug
  def maps(%{stream: stream, ringbuf_kb: kb}) when is_integer(kb) and kb > 0 do
    [IR.stream_map(stream, ringbuf_kb: kb)]
  end

  def maps(_opts), do: []

  @impl Refract.Plug
  def ir(%{stream: stream, action: action, every: every}) do
    desc =
      if every > 1 do
        "sample 1/#{every} packets into RingBuf #{inspect(stream)}"
      else
        "emit packet event into RingBuf #{inspect(stream)}"
      end

    [
      %IR.Op{
        op: :emit_ringbuf,
        args: %{
          stream: stream,
          action: action,
          every: every
        },
        plug: __MODULE__,
        desc: desc
      }
    ]
  end
end
