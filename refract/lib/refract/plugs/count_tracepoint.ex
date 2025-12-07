defmodule Refract.Plugs.CountTracepoint do
  @moduledoc """
  Increments a `:percpu_array` (lock-free) or `:array` (atomic) counter map on
  every kernel tracepoint invocation inside a `trace` hook block.

  Options:
    * `:map` / `:counter` - counter map name (default `:tp_cnt`)
    * `:type` - `:percpu_array` (default) or `:array`
    * `:slot` - counter key index (default `0`)
  """

  use Refract.Plug

  alias Refract.IR

  @impl Refract.Plug
  def init(opts) when is_list(opts) do
    %{
      map: Keyword.get(opts, :map) || Keyword.get(opts, :counter) || :tp_cnt,
      type: Keyword.get(opts, :type, :percpu_array),
      slot: Keyword.get(opts, :slot, 0)
    }
  end

  @impl Refract.Plug
  def maps(%{map: map_id, type: type, slot: slot}) do
    [IR.counter_map(map_id, type: type, max_entries: slot + 1)]
  end

  @impl Refract.Plug
  def ir(%{map: map_id, slot: slot}) do
    [
      %IR.Op{
        op: :count_tracepoint,
        args: %{map: map_id, slot: slot},
        plug: __MODULE__,
        desc: "count tracepoint hits (slot #{slot}) in #{inspect(map_id)}"
      }
    ]
  end
end
