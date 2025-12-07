defmodule Refract.Plugs.CountPackets do
  @moduledoc """
  Increments a `:percpu_array` (lock-free) or `:array` (atomic) counter map at
  slot `0` (configurable via `:slot`), and optionally accumulates packet byte
  length (`data_end - data`) at slot `1` (configurable via `:byte_slot`).

  Options:
    * `:map` / `:counter` - counter map name (default `:pkt_cnt`)
    * `:type` - `:percpu_array` (default) or `:array`
    * `:slot` - packet counter key index (default `0`)
    * `:bytes` - also count packet bytes when `true` (default `false`)
    * `:byte_slot` - byte counter key index (default `1`)
  """

  use Refract.Plug

  alias Refract.IR

  @impl Refract.Plug
  def init(opts) when is_list(opts) do
    map_id = Keyword.get(opts, :map) || Keyword.get(opts, :counter) || :pkt_cnt
    slot = Keyword.get(opts, :slot, 0)
    bytes = Keyword.get(opts, :bytes, false)
    byte_slot = Keyword.get(opts, :byte_slot, 1)
    type = Keyword.get(opts, :type, :percpu_array)

    %{
      map: map_id,
      type: type,
      slot: slot,
      bytes: bytes,
      byte_slot: byte_slot
    }
  end

  @impl Refract.Plug
  def maps(%{map: map_id, type: type, slot: slot, bytes: bytes, byte_slot: byte_slot}) do
    max_entries = if bytes, do: max(slot, byte_slot) + 1, else: slot + 1
    [IR.counter_map(map_id, type: type, max_entries: max_entries)]
  end

  @impl Refract.Plug
  def ir(%{map: map_id, slot: slot, bytes: bytes, byte_slot: byte_slot}) do
    desc =
      if bytes do
        "count packets (slot #{slot}) and bytes (slot #{byte_slot}) in #{inspect(map_id)}"
      else
        "count packets (slot #{slot}) in #{inspect(map_id)}"
      end

    [
      %IR.Op{
        op: :count_packets,
        args: %{
          map: map_id,
          slot: slot,
          bytes: bytes,
          byte_slot: byte_slot
        },
        plug: __MODULE__,
        desc: desc
      }
    ]
  end
end
