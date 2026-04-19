defmodule Refract.Plugs.Blocklist do
  @moduledoc """
  Looks up the packet's IPv4 source (or destination) address against a
  module-level exact IPv4 map (`:hash` / `:lru_hash`, 4-byte key) or CIDR
  longest-prefix-match map (`:lpm_trie`, 8-byte
  `<<32::32-little, ipv4::32-big>>` key).

  On a map hit, optionally increments a counter and emits a 16-byte RingBuf
  event, then halts with `:drop` (or custom `:action`).

  Options:
    * `:map` - target blocklist map atom (required)
    * `:field` - `:src` (default) or `:dst`
    * `:action` - `:drop` (default) or `:pass`
    * `:count` - optional counter map name to increment on hit
    * `:emit` - optional RingBuf stream name to emit an event on hit
    * `:type` - optional map type (`:lpm_ipv4`, `:lru_hash`, `:hash`) when
      auto-declaring maps for standalone pipelines
    * `:max_entries` - optional map capacity when auto-declaring maps
    * `:cidrs` - optional list of CIDR strings validated statically at compile time
  """

  use Refract.Plug

  alias Refract.IR

  @impl Refract.Plug
  def init(opts) when is_list(opts) do
    {map_id, default_field} =
      cond do
        Keyword.has_key?(opts, :dst_in) -> {Keyword.fetch!(opts, :dst_in), :dst}
        Keyword.has_key?(opts, :src_in) -> {Keyword.fetch!(opts, :src_in), :src}
        true -> {Keyword.get(opts, :map) || Keyword.get(opts, :list), :src}
      end

    if is_nil(map_id) do
      raise ArgumentError, "Refract.Plugs.Blocklist requires :map, :src_in, or :dst_in option"
    end

    field = Keyword.get(opts, :field, default_field)

    if field not in [:src, :dst] do
      raise ArgumentError,
            "Refract.Plugs.Blocklist :field must be :src or :dst, got: #{inspect(field)}"
    end

    %{
      map: map_id,
      field: field,
      action: Keyword.get(opts, :action, :drop),
      count: Keyword.get(opts, :count),
      emit: Keyword.get(opts, :emit),
      type: Keyword.get(opts, :type),
      max_entries: Keyword.get(opts, :max_entries, 10_000),
      cidrs: Keyword.get(opts, :cidrs, [])
    }
  end

  @impl Refract.Plug
  def maps(%{map: map_id, type: type, max_entries: max_entries}) when not is_nil(type) do
    [IR.blocklist_map(map_id, type: type, max_entries: max_entries)]
  end

  def maps(_opts), do: []

  @impl Refract.Plug
  def ir(%{map: map_id, field: field, action: action, count: count, emit: emit, cidrs: cidrs}) do
    [
      %IR.Op{
        op: :blocklist_lookup,
        args: %{
          map: map_id,
          field: field,
          action: action,
          count: count,
          emit: emit,
          validate_cidrs: cidrs
        },
        plug: __MODULE__,
        desc: "#{action} IPv4 #{field} in blocklist #{inspect(map_id)}"
      }
    ]
  end
end
