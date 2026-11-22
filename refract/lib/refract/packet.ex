defmodule Refract.Packet do
  @moduledoc """
  Ethernet, IPv4, UDP, and TCP packet builders plus IPv4, CIDR, LPM key, and
  16-byte packed RingBuf event codecs.

  All network header fields use standard network byte order (big-endian) while
  LPM prefix lengths and RingBuf event metadata fields (`plug_id`, `action`)
  use little-endian `bpfel` encoding to match the kernel data plane.
  """

  import Bitwise

  @default_src_mac <<0x02, 0x00, 0x00, 0x00, 0x00, 0x01>>
  @default_dst_mac <<0x02, 0x00, 0x00, 0x00, 0x00, 0x02>>
  @default_src_ip <<192, 0, 2, 1>>
  @default_dst_ip <<198, 51, 100, 1>>
  @default_src_ip6 <<0x20, 0x01, 0x0D, 0xB8, 0::80, 0x00, 0x01>>
  @default_dst_ip6 <<0x20, 0x01, 0x0D, 0xB8, 0::80, 0x00, 0x02>>

  @ethertype_ipv4 0x0800
  @ethertype_ipv6 0x86DD
  @ethertype_8021q 0x8100
  @proto_tcp 6
  @proto_udp 17

  @event_actions %{
    0 => :cont,
    1 => :drop,
    2 => :pass,
    3 => :tx,
    4 => :redirect,
    5 => :aborted,
    6 => :next
  }

  @event_action_codes Map.new(@event_actions, fn {code, atom} -> {atom, code} end)

  @doc """
  Builds an Ethernet + IPv4 packet binary.

  Options:
    * `:src` - source IPv4 address (string, 4-tuple, 4-byte binary, or u32)
    * `:dst` - destination IPv4 address
    * `:proto` - IPv4 protocol byte (default `17` for UDP)
    * `:ihl` - IPv4 IHL in 32-bit words (default `5`; values `< 5` construct
      intentionally malformed headers for testing)
    * `:version` - IPv4 version nibble (default `4`)
    * `:ttl` - IPv4 TTL byte (default `64`)
    * `:ethertype` - 16-bit EtherType (default `0x0800`)
    * `:src_mac` - 6-byte source MAC address
    * `:dst_mac` - 6-byte destination MAC address
    * `:payload` - L4 payload binary (default `<<>>`)
  """
  def ipv4(opts \\ []) when is_list(opts) do
    dst_mac = Keyword.get(opts, :dst_mac, @default_dst_mac)
    src_mac = Keyword.get(opts, :src_mac, @default_src_mac)
    ethertype = Keyword.get(opts, :ethertype, @ethertype_ipv4)
    version = Keyword.get(opts, :version, 4)
    ihl = Keyword.get(opts, :ihl, 5)
    ttl = Keyword.get(opts, :ttl, 64)
    proto = Keyword.get(opts, :proto, @proto_udp)
    payload = Keyword.get(opts, :payload, <<>>)

    src_ip = parse_ipv4!(Keyword.get(opts, :src, @default_src_ip))
    dst_ip = parse_ipv4!(Keyword.get(opts, :dst, @default_dst_ip))

    if byte_size(dst_mac) != 6 or byte_size(src_mac) != 6 do
      raise ArgumentError, "MAC addresses must be 6 bytes"
    end

    if not (is_integer(ihl) and ihl >= 0 and ihl <= 15) do
      raise ArgumentError, "IPv4 ihl must be an integer in 0..15, got: #{inspect(ihl)}"
    end

    opt_bytes = if ihl > 5, do: :binary.copy(<<0>>, (ihl - 5) * 4), else: <<>>
    ip_hdr_len = 20 + byte_size(opt_bytes)
    total_len = ip_hdr_len + byte_size(payload)
    ver_ihl = (version &&& 0xF) <<< 4 ||| (ihl &&& 0xF)

    hdr_no_csum =
      <<ver_ihl::8, 0::8, total_len::big-16, 0::big-16, 0::big-16, ttl::8, proto::8, 0::big-16,
        src_ip::binary-size(4), dst_ip::binary-size(4), opt_bytes::binary>>

    csum = ipv4_checksum(hdr_no_csum)

    <<prefix::binary-size(10), _zero::big-16, suffix::binary>> = hdr_no_csum
    ip_hdr = <<prefix::binary, csum::big-16, suffix::binary>>

    <<dst_mac::binary-size(6), src_mac::binary-size(6), ethertype::big-16, ip_hdr::binary,
      payload::binary>>
    |> maybe_wrap_vlan(Keyword.get(opts, :vlan))
  end

  @doc """
  Builds an Ethernet + IPv6 packet binary.

  Options:
    * `:src` - source IPv6 address (string, 8-tuple, or 16-byte binary)
    * `:dst` - destination IPv6 address (string, 8-tuple, or 16-byte binary)
    * `:proto` - IPv6 Next Header byte (default `6` for TCP)
    * `:hop_limit` - IPv6 Hop Limit byte (default `64`)
    * `:vlan` - optional 802.1Q VLAN ID (`0..4095`)
    * `:payload` - L4 payload binary (default `<<>>`)
  """
  def ipv6(opts \\ []) when is_list(opts) do
    dst_mac = Keyword.get(opts, :dst_mac, @default_dst_mac)
    src_mac = Keyword.get(opts, :src_mac, @default_src_mac)
    ethertype = Keyword.get(opts, :ethertype, @ethertype_ipv6)
    proto = Keyword.get(opts, :proto, @proto_tcp)
    hop_limit = Keyword.get(opts, :hop_limit, 64)
    payload = Keyword.get(opts, :payload, <<>>)

    src_ip6 = parse_ipv6!(Keyword.get(opts, :src, @default_src_ip6))
    dst_ip6 = parse_ipv6!(Keyword.get(opts, :dst, @default_dst_ip6))

    if byte_size(dst_mac) != 6 or byte_size(src_mac) != 6 do
      raise ArgumentError, "MAC addresses must be 6 bytes"
    end

    ip6_hdr =
      <<6::4, 0::8, 0::20, byte_size(payload)::big-16, proto::8, hop_limit::8,
        src_ip6::binary-size(16), dst_ip6::binary-size(16)>>

    <<dst_mac::binary-size(6), src_mac::binary-size(6), ethertype::big-16, ip6_hdr::binary,
      payload::binary>>
    |> maybe_wrap_vlan(Keyword.get(opts, :vlan))
  end

  @doc """
  Builds an Ethernet + IPv6 + TCP packet binary.
  """
  def tcp6(opts \\ []) when is_list(opts) do
    sport = validate_port!(Keyword.get(opts, :sport, 54_321))
    dport = validate_port!(Keyword.get(opts, :dport, 443))
    seq = Keyword.get(opts, :seq, 1)
    ack = Keyword.get(opts, :ack, 0)
    flags = Keyword.get(opts, :flags, 0x02)
    window = Keyword.get(opts, :window, 65_535)
    payload = Keyword.get(opts, :payload, <<>>)

    tcp_bin =
      <<sport::big-16, dport::big-16, seq::big-32, ack::big-32, 5::4, 0::4, flags::8,
        window::big-16, 0::big-16, 0::big-16, payload::binary>>

    opts
    |> Keyword.put(:proto, @proto_tcp)
    |> Keyword.put(:payload, tcp_bin)
    |> ipv6()
  end

  @doc """
  Wraps an Ethernet frame with an 802.1Q VLAN tag (`tpid` defaults to `0x8100`).
  """
  def wrap_vlan(
        <<dst_mac::binary-size(6), src_mac::binary-size(6), rest::binary>>,
        vlan_id,
        tpid \\ @ethertype_8021q
      )
      when is_integer(vlan_id) and vlan_id in 0..4095 do
    <<dst_mac::binary-size(6), src_mac::binary-size(6), tpid::big-16, vlan_id::big-16,
      rest::binary>>
  end

  defp maybe_wrap_vlan(frame, nil), do: frame
  defp maybe_wrap_vlan(frame, vlan_id) when is_integer(vlan_id), do: wrap_vlan(frame, vlan_id)

  defp parse_ipv6!(<<_::128>> = bin), do: bin

  defp parse_ipv6!(input) do
    case Refract.Schema.encode(:ipv6, input) do
      {:ok, bin} -> bin
      {:error, reason} -> raise ArgumentError, "invalid IPv6 address: #{inspect(reason)}"
    end
  end

  @doc """
  Builds an Ethernet + IPv4 + UDP packet binary.

  Accepts all `ipv4/1` options plus:
    * `:sport` - source UDP port (default `54321`)
    * `:dport` - destination UDP port (default `53`)
    * `:payload` - UDP payload binary (default `<<>>`)
  """
  def udp(opts \\ []) when is_list(opts) do
    sport = validate_port!(Keyword.get(opts, :sport, 54_321))
    dport = validate_port!(Keyword.get(opts, :dport, 53))
    payload = Keyword.get(opts, :payload, <<>>)
    udp_len = 8 + byte_size(payload)
    udp_bin = <<sport::big-16, dport::big-16, udp_len::big-16, 0::big-16, payload::binary>>

    opts
    |> Keyword.put(:proto, @proto_udp)
    |> Keyword.put(:payload, udp_bin)
    |> ipv4()
  end

  @doc """
  Builds an Ethernet + IPv4 + TCP packet binary.

  Accepts all `ipv4/1` options plus:
    * `:sport` - source TCP port (default `54321`)
    * `:dport` - destination TCP port (default `443`)
    * `:seq` - TCP sequence number (default `1`)
    * `:ack` - TCP acknowledgment number (default `0`)
    * `:flags` - TCP flags byte (default `0x02` SYN)
    * `:window` - TCP window size (default `65535`)
    * `:payload` - TCP payload binary (default `<<>>`)
  """
  def tcp(opts \\ []) when is_list(opts) do
    sport = validate_port!(Keyword.get(opts, :sport, 54_321))
    dport = validate_port!(Keyword.get(opts, :dport, 443))
    seq = Keyword.get(opts, :seq, 1)
    ack = Keyword.get(opts, :ack, 0)
    flags = Keyword.get(opts, :flags, 0x02)
    window = Keyword.get(opts, :window, 65_535)
    payload = Keyword.get(opts, :payload, <<>>)

    tcp_bin =
      <<sport::big-16, dport::big-16, seq::big-32, ack::big-32, 5::4, 0::4, flags::8,
        window::big-16, 0::big-16, 0::big-16, payload::binary>>

    opts
    |> Keyword.put(:proto, @proto_tcp)
    |> Keyword.put(:payload, tcp_bin)
    |> ipv4()
  end

  @doc """
  Builds a raw TLS ClientHello record binary for testing SNI, ECH, PQ, and
  segmented ClientHello handling.

      payload = Refract.Packet.tls_client_hello_payload(sni: "evil.example.com")

  Options:
    * `:sni` - hostname string (or `nil` to omit the SNI extension)
    * `:ech` - include TLS extension `0xFE0D` (default `false`)
    * `:ech_before_sni` - place `0xFE0D` before `0x0000` (default `false`)
    * `:extra_extensions` - list of `{type_u16, data_bin}` prepended before SNI
    * `:trailing_extensions` - list of `{type_u16, data_bin}` appended after SNI
    * `:omit_extensions_header` - omit the 2-byte extensions length when no
      extensions are present (default `false`)
    * `:split_before_sni` - truncate the TLS record just before the SNI
      extension while keeping the full announced TLS record length (default `false`)
    * `:truncate_to` - explicit maximum byte length of the returned TLS record
  """
  def tls_client_hello_payload(opts \\ []) when is_list(opts) do
    sni = Keyword.get(opts, :sni)
    ech? = Keyword.get(opts, :ech, false)
    ech_before_sni? = Keyword.get(opts, :ech_before_sni, false)
    extra_exts = Keyword.get(opts, :extra_extensions, [])
    trailing_exts = Keyword.get(opts, :trailing_extensions, [])
    omit_ext_hdr? = Keyword.get(opts, :omit_extensions_header, false)
    split_before_sni? = Keyword.get(opts, :split_before_sni, false)
    truncate_to = Keyword.get(opts, :truncate_to)

    sni_ext =
      if is_binary(sni) do
        entry = <<0::8, byte_size(sni)::big-16, sni::binary>>
        payload = <<byte_size(entry)::big-16, entry::binary>>
        [{0x0000, payload}]
      else
        []
      end

    ech_ext =
      if ech? do
        # Minimal outer ECH extension payload (type 0xFE0D)
        [{0xFE0D, <<0::8, 0x0001::big-16, 0x0001::big-16, 0x01::8, 0::big-16, 0::big-16>>}]
      else
        []
      end

    middle_exts =
      if ech_before_sni? do
        ech_ext ++ sni_ext
      else
        sni_ext ++ ech_ext
      end

    all_exts = extra_exts ++ middle_exts ++ trailing_exts

    ext_bytes =
      Enum.map(all_exts, fn {ext_type, ext_data} ->
        <<ext_type::big-16, byte_size(ext_data)::big-16, ext_data::binary>>
      end)
      |> IO.iodata_to_binary()

    prefix_exts_bytes =
      (extra_exts ++ if(ech_before_sni?, do: ech_ext, else: []))
      |> Enum.map(fn {ext_type, ext_data} ->
        <<ext_type::big-16, byte_size(ext_data)::big-16, ext_data::binary>>
      end)
      |> IO.iodata_to_binary()

    ext_block =
      if all_exts == [] and omit_ext_hdr? do
        <<>>
      else
        <<byte_size(ext_bytes)::big-16, ext_bytes::binary>>
      end

    random = :binary.copy(<<0x42>>, 32)
    session_id = <<32::8, :binary.copy(<<0x11>>, 32)::binary>>
    cipher_suites = <<6::big-16, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03>>
    compression = <<1::8, 0::8>>

    ch_head =
      <<0x03, 0x03, random::binary, session_id::binary, cipher_suites::binary,
        compression::binary>>

    ch_body = ch_head <> ext_block
    handshake = <<0x01::8, byte_size(ch_body)::big-24, ch_body::binary>>
    record = <<0x16::8, 0x03::8, 0x01::8, byte_size(handshake)::big-16, handshake::binary>>

    record =
      if split_before_sni? do
        # Cut right before the SNI extension (after 5B record + 4B handshake + ch_head + 2B ext_len + prefix_exts)
        cut =
          min(5 + 4 + byte_size(ch_head) + 2 + byte_size(prefix_exts_bytes), byte_size(record))

        binary_part(record, 0, cut)
      else
        record
      end

    if is_integer(truncate_to) and truncate_to >= 0 do
      binary_part(record, 0, min(truncate_to, byte_size(record)))
    else
      record
    end
  end

  @doc """
  Builds an Ethernet + IPv4 + TCP packet carrying a TLS ClientHello payload.

      pkt = Refract.Packet.tls_client_hello(sni: "evil.example.com")

  Accepts all `tcp/1` options (`:flags` defaults to `0x18` PSH+ACK, `:dport`
  defaults to `443`) plus all `tls_client_hello_payload/1` options (`:sni`,
  `:ech`, `:ech_before_sni`, `:extra_extensions`, `:trailing_extensions`,
  `:split_before_sni`, `:truncate_to`).
  """
  def tls_client_hello(opts \\ []) when is_list(opts) do
    payload = tls_client_hello_payload(opts)

    opts
    |> Keyword.put_new(:flags, 0x18)
    |> Keyword.put_new(:dport, 443)
    |> Keyword.put(:payload, payload)
    |> tcp()
  end

  @doc """
  Builds an Ethernet + IPv6 + TCP packet carrying a TLS ClientHello payload.
  """
  def tls_client_hello6(opts \\ []) when is_list(opts) do
    payload = tls_client_hello_payload(opts)

    opts
    |> Keyword.put_new(:flags, 0x18)
    |> Keyword.put_new(:dport, 443)
    |> Keyword.put(:payload, payload)
    |> tcp6()
  end

  @doc """
  Returns a raw packet binary or constructs a zero-filled raw frame of `:size`
  bytes (optionally overriding `:ethertype` when `size >= 14`).
  """
  def raw(bin) when is_binary(bin), do: bin

  def raw(opts) when is_list(opts) do
    size = Keyword.get(opts, :size, 0)

    if not (is_integer(size) and size >= 0) do
      raise ArgumentError, "raw packet size must be a non-negative integer"
    end

    case Keyword.fetch(opts, :ethertype) do
      {:ok, et} when size >= 14 ->
        tail = :binary.copy(<<0>>, size - 14)
        <<@default_dst_mac::binary, @default_src_mac::binary, et::big-16, tail::binary>>

      _ ->
        :binary.copy(<<0>>, size)
    end
  end

  @doc """
  Strips a leading 14-byte IPv4/IPv6 Ethernet header from a frame so it can be
  inspected directly as an L3 packet (as seen by `cgroup_skb` hooks).

  Returns `bin` unchanged when it is already a raw L3 IPv4/IPv6 packet or does
  not carry an Ethernet IPv4 (`0x0800`) / IPv6 (`0x86DD`) header.
  """
  def strip_ethernet(bin) when is_binary(bin) do
    if ethernet_ip_frame?(bin) do
      <<_eth::binary-size(14), l3::binary>> = bin
      l3
    else
      bin
    end
  end

  @doc """
  Ensures an IPv4/IPv6 packet carries a leading 14-byte Ethernet header (used
  when feeding raw L3 packets into Linux `BPF_PROG_TEST_RUN` for `cgroup_skb`,
  where the kernel calls `eth_type_trans` to strip 14 bytes before entering
  the `cgroup_skb` program).
  """
  def ensure_ethernet(bin) when is_binary(bin) do
    if ethernet_ip_frame?(bin) do
      bin
    else
      ethertype =
        case bin do
          <<ver_ihl::8, _::binary>> when ver_ihl >>> 4 == 6 -> 0x86DD
          _ -> @ethertype_ipv4
        end

      <<@default_dst_mac::binary, @default_src_mac::binary, ethertype::big-16, bin::binary>>
    end
  end

  defp ethernet_ip_frame?(
         <<first_byte::8, _::8, ip_total_len::big-16, _::binary-size(8), ethertype::big-16,
           _rest::binary>> = bin
       )
       when ethertype in [0x0800, 0x86DD] do
    ver0 = first_byte >>> 4
    ihl0 = first_byte &&& 0x0F
    looks_like_raw_ipv4 = ver0 == 4 and ihl0 >= 5 and ip_total_len == byte_size(bin)
    looks_like_raw_ipv6 = ver0 == 6 and byte_size(bin) >= 40
    not (looks_like_raw_ipv4 or looks_like_raw_ipv6)
  end

  defp ethernet_ip_frame?(_), do: false

  @doc """
  Parses an IPv4 address from a dotted string, 4-tuple, 4-byte binary, or
  unsigned 32-bit integer into a 4-byte network-order binary.
  """
  def parse_ipv4(<<_::32>> = bin), do: {:ok, bin}

  def parse_ipv4({a, b, c, d})
      when a in 0..255 and b in 0..255 and c in 0..255 and d in 0..255 do
    {:ok, <<a::8, b::8, c::8, d::8>>}
  end

  def parse_ipv4(int) when is_integer(int) and int >= 0 and int <= 0xFFFF_FFFF do
    {:ok, <<int::big-32>>}
  end

  def parse_ipv4(str) when is_binary(str) do
    case :inet.parse_ipv4strict_address(String.to_charlist(str)) do
      {:ok, {a, b, c, d}} -> {:ok, <<a::8, b::8, c::8, d::8>>}
      {:error, _} -> {:error, {:invalid_ipv4, str}}
    end
  end

  def parse_ipv4(other), do: {:error, {:invalid_ipv4, other}}

  @doc """
  Like `parse_ipv4/1`, raising `ArgumentError` on invalid input.
  """
  def parse_ipv4!(input) do
    case parse_ipv4(input) do
      {:ok, bin} -> bin
      {:error, reason} -> raise ArgumentError, "invalid IPv4 address: #{inspect(reason)}"
    end
  end

  @doc """
  Formats a 4-byte IPv4 binary as a dotted-quad string.
  """
  def format_ipv4(<<a::8, b::8, c::8, d::8>>), do: "#{a}.#{b}.#{c}.#{d}"

  @doc """
  Parses an IPv4 CIDR string (`"10.0.0.0/8"`) or `{ip, prefixlen}` tuple into
  `{:ok, {masked_ipv4_bin, prefixlen}}`.
  """
  def parse_cidr(str) when is_binary(str) do
    case String.split(str, "/") do
      [ip_str, prefix_str] ->
        with {:ok, ip_bin} <- parse_ipv4(ip_str),
             {prefix, ""} <- Integer.parse(prefix_str),
             true <- prefix in 0..32 do
          {:ok, {mask_ipv4(ip_bin, prefix), prefix}}
        else
          _ -> {:error, {:invalid_cidr, str}}
        end

      [ip_str] ->
        with {:ok, ip_bin} <- parse_ipv4(ip_str) do
          {:ok, {ip_bin, 32}}
        else
          _ -> {:error, {:invalid_cidr, str}}
        end

      _ ->
        {:error, {:invalid_cidr, str}}
    end
  end

  def parse_cidr({ip, prefix}) when is_integer(prefix) and prefix in 0..32 do
    with {:ok, ip_bin} <- parse_ipv4(ip) do
      {:ok, {mask_ipv4(ip_bin, prefix), prefix}}
    end
  end

  def parse_cidr(other), do: {:error, {:invalid_cidr, other}}

  @doc """
  Masks a 4-byte IPv4 binary to `prefixlen` leading bits (`0..32`).
  """
  def mask_ipv4(<<_ip::big-32>>, 0), do: <<0::32>>

  def mask_ipv4(<<ip::big-32>>, prefix) when prefix in 1..32 do
    mask = bsl(0xFFFF_FFFF, 32 - prefix) &&& 0xFFFF_FFFF
    <<band(ip, mask)::big-32>>
  end

  @doc """
  Encodes a CIDR string or `{ip, prefixlen}` into the 8-byte kernel
  `BPF_MAP_TYPE_LPM_TRIE` IPv4 key: `<<prefixlen::32-little, ipv4::32-big>>`.
  """
  def encode_lpm_key(cidr_or_ip) do
    case parse_cidr(cidr_or_ip) do
      {:ok, {ip_bin, prefix}} -> {:ok, <<prefix::little-32, ip_bin::binary-size(4)>>}
      {:error, _} = err -> err
    end
  end

  def encode_lpm_key(ip, prefix) when is_integer(prefix) and prefix in 0..32 do
    case parse_ipv4(ip) do
      {:ok, ip_bin} ->
        masked = mask_ipv4(ip_bin, prefix)
        {:ok, <<prefix::little-32, masked::binary-size(4)>>}

      {:error, _} = err ->
        err
    end
  end

  def encode_lpm_key(ip, prefix), do: {:error, {:invalid_cidr, {ip, prefix}}}

  @doc """
  Encodes a compact 16-byte RingBuf packet event matching the kernel data plane
  layout:
  `<<plug_id::16-little, action::16-little, ipv4_src::32-big, ipv4_dst::32-big, sport::16-big, dport::16-big>>`.
  """
  def encode_event(plug_id, action, ipv4_src, ipv4_dst, sport, dport)
      when is_integer(plug_id) and is_binary(ipv4_src) and byte_size(ipv4_src) == 4 and
             is_binary(ipv4_dst) and byte_size(ipv4_dst) == 4 and is_integer(sport) and
             is_integer(dport) do
    action_code = encode_action_code(action)

    <<plug_id::little-16, action_code::little-16, ipv4_src::binary-size(4),
      ipv4_dst::binary-size(4), sport::big-16, dport::big-16>>
  end

  @doc """
  Decodes a 16-byte packed RingBuf event binary into a map.
  """
  def decode_event(
        <<plug_id::little-16, action_code::little-16, ipv4_src::binary-size(4),
          ipv4_dst::binary-size(4), sport::big-16, dport::big-16>>
      ) do
    {:ok,
     %{
       plug_id: plug_id,
       action: decode_action_code(action_code),
       action_code: action_code,
       ipv4_src: ipv4_src,
       ipv4_dst: ipv4_dst,
       src_ip: format_ipv4(ipv4_src),
       dst_ip: format_ipv4(ipv4_dst),
       sport: sport,
       dport: dport
     }}
  end

  def decode_event(other), do: {:error, {:invalid_event_binary, other}}

  @doc """
  Returns the numeric 16-bit event action code for an action atom.
  """
  def encode_action_code(code) when is_integer(code) and code >= 0 and code <= 0xFFFF, do: code

  def encode_action_code(action) when is_atom(action) do
    Map.fetch!(@event_action_codes, action)
  end

  @doc """
  Decodes a numeric 16-bit event action code back to an action atom.
  """
  def decode_action_code(code) when is_integer(code) do
    Map.get(@event_actions, code, {:unknown, code})
  end

  defp validate_port!(port) when is_integer(port) and port in 0..65_535, do: port

  defp validate_port!(other) do
    raise ArgumentError, "port must be an integer in 0..65535, got: #{inspect(other)}"
  end

  defp ipv4_checksum(bin) do
    sum = sum_u16_be(bin, 0)
    folded = fold_checksum(sum)
    bnot(folded) &&& 0xFFFF
  end

  defp sum_u16_be(<<word::big-16, rest::binary>>, acc), do: sum_u16_be(rest, acc + word)
  defp sum_u16_be(<<byte::8>>, acc), do: acc + bsl(byte, 8)
  defp sum_u16_be(<<>>, acc), do: acc

  defp fold_checksum(sum) when sum > 0xFFFF do
    fold_checksum((sum &&& 0xFFFF) + (sum >>> 16))
  end

  defp fold_checksum(sum), do: sum
end
