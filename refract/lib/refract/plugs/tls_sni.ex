defmodule Refract.Plugs.TLSSNI do
  @moduledoc """
  Pure-Elixir, zero-`clang` TLS ClientHello SNI domain filter for `tcx` and
  `cgroup_skb` hooks.

      defmodule MyEdge.EgressSNI do
        use Refract

        blocklist :blocked_domains, type: :lpm_domain, max_entries: 10_000
        counter   :sni_blocked
        stream    :sni_alerts, ringbuf_kb: 256

        tcx :egress, direction: :egress do
          plug Refract.Plugs.TLSSNI,
            domains: :blocked_domains,
            mode: :blocklist,
            ech_action: :pass,
            split_action: :pass,
            count: :sni_blocked,
            emit: :sni_alerts

          default :pass
        end
      end

  Matches exact FQDNs (`"evil.example.com"`) and arbitrary-depth wildcard rules
  (`"*.blocked.org"`) via a single reversed-FQDN `LPM_TRIE` lookup, caches
  per-flow verdicts in a hidden 5-tuple `LRU_HASH` (`"__refract_sni_flows"`),
  and clears stale entries on `TCP SYN`.

  Options:
    * `:domains` (or `:map`) - required `type: :lpm_domain` map atom
    * `:mode` - `:blocklist` (default, drop on match) or `:allowlist` (drop on miss)
    * `:ech_action` - `:pass` (default) or `:drop` when TLS extension `0xFE0D` (ECH) is seen
    * `:split_action` - `:pass` (default), `:drop`, or `:alert` when ClientHello extensions
      are truncated before SNI
    * `:max_extensions` - bounded TLS extension scan iterations (`1..64`, default `16`)
    * `:flow_entries` - capacity of the hidden 5-tuple `LRU_HASH` flow cache (default `65_536`)
    * `:count` - optional counter map incremented on drop
    * `:emit` - optional RingBuf stream emitted on drop (and on `:alert` split events)
    * `:max_entries` - optional map capacity when auto-declaring standalone pipeline maps
  """

  use Refract.Plug

  alias Refract.IR

  @impl Refract.Plug
  def init(opts) when is_list(opts) do
    map_id = Keyword.get(opts, :domains) || Keyword.get(opts, :map) || Keyword.get(opts, :list)

    if is_nil(map_id) do
      raise ArgumentError, "Refract.Plugs.TLSSNI requires :domains (or :map) option"
    end

    mode = Keyword.get(opts, :mode, :blocklist)

    if mode not in [:blocklist, :allowlist] do
      raise ArgumentError,
            "Refract.Plugs.TLSSNI :mode must be :blocklist or :allowlist, got: #{inspect(mode)}"
    end

    ech_action = Keyword.get(opts, :ech_action, :pass)

    if ech_action not in [:pass, :drop] do
      raise ArgumentError,
            "Refract.Plugs.TLSSNI :ech_action must be :pass or :drop, got: #{inspect(ech_action)}"
    end

    split_action = Keyword.get(opts, :split_action, :pass)

    if split_action not in [:pass, :drop, :alert] do
      raise ArgumentError,
            "Refract.Plugs.TLSSNI :split_action must be :pass, :drop, or :alert, got: #{inspect(split_action)}"
    end

    max_extensions = Keyword.get(opts, :max_extensions, 16)

    if not (is_integer(max_extensions) and max_extensions in 1..64) do
      raise ArgumentError,
            "Refract.Plugs.TLSSNI :max_extensions must be an integer in 1..64, got: #{inspect(max_extensions)}"
    end

    flow_entries = Keyword.get(opts, :flow_entries, 65_536)

    if not (is_integer(flow_entries) and flow_entries >= 1) do
      raise ArgumentError,
            "Refract.Plugs.TLSSNI :flow_entries must be a positive integer, got: #{inspect(flow_entries)}"
    end

    %{
      map: map_id,
      mode: mode,
      ech_action: ech_action,
      split_action: split_action,
      max_extensions: max_extensions,
      flow_entries: flow_entries,
      count: Keyword.get(opts, :count),
      emit: Keyword.get(opts, :emit),
      max_entries: Keyword.get(opts, :max_entries)
    }
  end

  @impl Refract.Plug
  def maps(%{map: map_id, max_entries: max_entries}) when is_integer(max_entries) do
    [IR.blocklist_map(map_id, type: :lpm_domain, max_entries: max_entries)]
  end

  def maps(_opts), do: []

  @impl Refract.Plug
  def ir(opts) do
    [
      %IR.Op{
        op: :tls_sni,
        args: %{
          map: opts.map,
          mode: opts.mode,
          ech_action: opts.ech_action,
          split_action: opts.split_action,
          max_extensions: opts.max_extensions,
          flow_entries: opts.flow_entries,
          count: opts.count,
          emit: opts.emit
        },
        plug: __MODULE__,
        desc: "TLS SNI #{opts.mode} filter using #{inspect(opts.map)}"
      }
    ]
  end
end
