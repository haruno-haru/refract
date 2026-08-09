defmodule RefractC.Plugs.TLSSNI do
  @moduledoc """
  C CO-RE TLS ClientHello SNI filter (`bpf_iter_num` up to 64 extensions,
  IPv4 + IPv6, 802.1Q/802.1ad VLANs, ECH detection, optional `tproxy_port`
  punt for split PQ `ClientHello` reassembly, reversed-FQDN `LPM_TRIE`, and
  5-tuple `LRU_HASH` flow cache) for `use RefractC` `tcx` and `cgroup` hooks.

      defmodule MyEdge.FullSNI do
        use RefractC

        blocklist :blocked_domains, type: :lpm_domain, max_entries: 10_000
        counter   :sni_blocked
        stream    :sni_alerts, ringbuf_kb: 256

        tcx :egress, direction: :egress do
          plug RefractC.Plugs.TLSSNI,
            domains: :blocked_domains,
            mode: :blocklist,
            max_extensions: 64,
            ipv6: true,
            vlan: true,
            ech_action: :drop,
            split_action: :drop,
            count: :sni_blocked,
            emit: :sni_alerts

          default :pass
        end
      end

  With userspace `TPROXY` punt on split PQ `ClientHello`:

      plug RefractC.Plugs.TLSSNI,
        domains: :blocked_domains,
        split_action: {:tproxy, 15001},
        tproxy_mark: 0x1501,
        emit: :sni_alerts

  Requires `use RefractC` (`:refract_c`). Using this plug inside a pure-Elixir
  `use Refract` module fails cleanly at compile time with an actionable hint.

  Options:
    * `:domains` (or `:map` / `:list`) - required `type: :lpm_domain` map atom
    * `:mode` - `:blocklist` (default, drop on match) or `:allowlist` (drop on miss)
    * `:max_extensions` - `bpf_iter_num` TLS extension scan cap (`1..64`, default `64`)
    * `:ipv6` - enable IPv6 TCP parsing alongside IPv4 (default `true`)
    * `:vlan` - strip up to two 802.1Q/802.1ad VLAN headers on `tcx` (default `true`)
    * `:ech_action` - `:pass` (default) or `:drop` when TLS extension `0xFE0D` (ECH) is seen
    * `:split_action` - `:pass` (default), `:drop`, `:alert`, `:tproxy`, or
      `{:tproxy, port}` when a `ClientHello` is truncated before SNI
    * `:tproxy_port` - optional userspace TPROXY port (`1..65535`); implied when
      `split_action: {:tproxy, port}` is used
    * `:tproxy_mark` - optional `u32` `skb->mark` set when punting split flows
      to TPROXY (defaults to `tproxy_port` when set, otherwise `1`)
    * `:flow_entries` - capacity of the hidden 5-tuple `LRU_HASH` flow cache (default `65_536`)
    * `:count` - optional counter map incremented on drop
    * `:emit` - optional RingBuf stream emitted on drop (and on `:alert`/`:tproxy` split events)
    * `:max_entries` - optional domain map capacity when auto-declaring standalone maps

  Emits `.rodata` globals (`tlssni_mode`, `tlssni_ech_action`,
  `tlssni_split_action`, `tlssni_tproxy_port`, `tlssni_tproxy_mark`) so policy
  flags can be inspected via `Refract.get_global/2` or overridden pre-load via
  `globals:`.
  """

  use Refract.Plug

  alias Refract.IR

  @impl Refract.Plug
  def init(opts) when is_list(opts) do
    map_id = Keyword.get(opts, :domains) || Keyword.get(opts, :map) || Keyword.get(opts, :list)

    if is_nil(map_id) do
      raise ArgumentError, "RefractC.Plugs.TLSSNI requires :domains (or :map) option"
    end

    mode = Keyword.get(opts, :mode, :blocklist)

    if mode not in [:blocklist, :allowlist] do
      raise ArgumentError,
            "RefractC.Plugs.TLSSNI :mode must be :blocklist or :allowlist, got: #{inspect(mode)}"
    end

    ech_action = Keyword.get(opts, :ech_action, :pass)

    if ech_action not in [:pass, :drop] do
      raise ArgumentError,
            "RefractC.Plugs.TLSSNI :ech_action must be :pass or :drop, got: #{inspect(ech_action)}"
    end

    raw_split = Keyword.get(opts, :split_action, :pass)
    explicit_tproxy_port = Keyword.get(opts, :tproxy_port)

    {split_action, tproxy_port} =
      case raw_split do
        {:tproxy, port} when is_integer(port) and port in 1..65_535 ->
          {{:tproxy, port}, explicit_tproxy_port || port}

        :tproxy ->
          if is_integer(explicit_tproxy_port) and explicit_tproxy_port in 1..65_535 do
            {{:tproxy, explicit_tproxy_port}, explicit_tproxy_port}
          else
            raise ArgumentError,
                  "RefractC.Plugs.TLSSNI split_action: :tproxy requires tproxy_port: in 1..65535"
          end

        a when a in [:pass, :drop, :alert] ->
          if not is_nil(explicit_tproxy_port) and
               not (is_integer(explicit_tproxy_port) and explicit_tproxy_port in 1..65_535) do
            raise ArgumentError,
                  "RefractC.Plugs.TLSSNI :tproxy_port must be in 1..65535, got: #{inspect(explicit_tproxy_port)}"
          end

          {a, explicit_tproxy_port}

        other ->
          raise ArgumentError,
                "RefractC.Plugs.TLSSNI :split_action must be :pass, :drop, :alert, or {:tproxy, port}, got: #{inspect(other)}"
      end

    tproxy_mark = Keyword.get(opts, :tproxy_mark, tproxy_port || 1)

    if not (is_integer(tproxy_mark) and tproxy_mark >= 1 and tproxy_mark <= 0xFFFF_FFFF) do
      raise ArgumentError,
            "RefractC.Plugs.TLSSNI :tproxy_mark must be a positive u32 integer, got: #{inspect(tproxy_mark)}"
    end

    max_extensions = Keyword.get(opts, :max_extensions, 64)

    if not (is_integer(max_extensions) and max_extensions in 1..64) do
      raise ArgumentError,
            "RefractC.Plugs.TLSSNI :max_extensions must be an integer in 1..64, got: #{inspect(max_extensions)}"
    end

    ipv6 = Keyword.get(opts, :ipv6, true)
    vlan = Keyword.get(opts, :vlan, true)

    unless is_boolean(ipv6) do
      raise ArgumentError, "RefractC.Plugs.TLSSNI :ipv6 must be boolean, got: #{inspect(ipv6)}"
    end

    unless is_boolean(vlan) do
      raise ArgumentError, "RefractC.Plugs.TLSSNI :vlan must be boolean, got: #{inspect(vlan)}"
    end

    flow_entries = Keyword.get(opts, :flow_entries, 65_536)

    if not (is_integer(flow_entries) and flow_entries >= 1) do
      raise ArgumentError,
            "RefractC.Plugs.TLSSNI :flow_entries must be a positive integer, got: #{inspect(flow_entries)}"
    end

    %{
      map: map_id,
      mode: mode,
      ech_action: ech_action,
      split_action: split_action,
      tproxy_port: tproxy_port,
      tproxy_mark: tproxy_mark,
      max_extensions: max_extensions,
      ipv6: ipv6,
      vlan: vlan,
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
        op: :tls_sni_c,
        args: %{
          map: opts.map,
          mode: opts.mode,
          ech_action: opts.ech_action,
          split_action: opts.split_action,
          tproxy_port: opts.tproxy_port,
          tproxy_mark: opts.tproxy_mark,
          max_extensions: opts.max_extensions,
          ipv6: opts.ipv6,
          vlan: opts.vlan,
          flow_entries: opts.flow_entries,
          count: opts.count,
          emit: opts.emit
        },
        plug: __MODULE__,
        desc:
          "C CO-RE TLS SNI #{opts.mode} filter (max_ext=#{opts.max_extensions}, ipv6=#{opts.ipv6}, vlan=#{opts.vlan}) using #{inspect(opts.map)}"
      }
    ]
  end
end
