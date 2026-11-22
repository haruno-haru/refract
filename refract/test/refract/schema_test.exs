defmodule Refract.SchemaTest do
  use ExUnit.Case, async: true

  alias Refract.Schema
  alias Refract.Schema.MapSpec

  @compile_time_stats Schema.compile!(packets: :u64, bytes: :u64, last_seen_ns: :u64)
  @compile_time_flow Schema.compile!({:ipv4, :ipv4, :be16, :be16, :u8})

  describe "primitive integer codecs and endianness" do
    test "encodes and decodes little-endian unsigned and signed integers" do
      assert Schema.byte_size(:u8) == 1
      assert Schema.byte_size(:u16) == 2
      assert Schema.byte_size(:u32) == 4
      assert Schema.byte_size(:u64) == 8
      assert Schema.byte_size(:i8) == 1
      assert Schema.byte_size(:i16) == 2
      assert Schema.byte_size(:i32) == 4
      assert Schema.byte_size(:i64) == 8

      assert {:ok, <<0xFF>>} = Schema.encode(:u8, 255)
      assert {:ok, 255} = Schema.decode(:u8, <<0xFF>>)

      assert {:ok, <<0x34, 0x12>>} = Schema.encode(:u16, 0x1234)
      assert {:ok, 0x1234} = Schema.decode(:u16, <<0x34, 0x12>>)

      assert {:ok, <<0x78, 0x56, 0x34, 0x12>>} = Schema.encode(:u32, 0x1234_5678)
      assert {:ok, 0x1234_5678} = Schema.decode(:u32, <<0x78, 0x56, 0x34, 0x12>>)

      max_u64 = 0xFFFF_FFFF_FFFF_FFFF
      assert {:ok, <<max_u64::little-unsigned-64>>} = Schema.encode(:u64, max_u64)
      assert {:ok, ^max_u64} = Schema.decode(:u64, <<max_u64::little-unsigned-64>>)

      assert {:ok, <<-1::little-signed-32>>} = Schema.encode(:i32, -1)
      assert {:ok, -1} = Schema.decode(:i32, <<-1::little-signed-32>>)

      min_i32 = -2_147_483_648
      max_i32 = 2_147_483_647
      assert {:ok, ^min_i32} = Schema.decode(:i32, Schema.encode!(:i32, min_i32))
      assert {:ok, ^max_i32} = Schema.decode(:i32, Schema.encode!(:i32, max_i32))

      min_i64 = -9_223_372_036_854_775_808
      max_i64 = 9_223_372_036_854_775_807
      assert {:ok, ^min_i64} = Schema.decode(:i64, Schema.encode!(:i64, min_i64))
      assert {:ok, ^max_i64} = Schema.decode(:i64, Schema.encode!(:i64, max_i64))
    end

    test "encodes and decodes network big-endian integers automatically" do
      be16 = Schema.compile!(:be16)
      be32 = Schema.compile!(:be32)
      be64 = Schema.compile!(:be64)

      assert [%{name: :value, type: :be16, offset: 0, size: 2, endian: :big}] = be16.fields
      assert [%{name: :value, type: :be32, offset: 0, size: 4, endian: :big}] = be32.fields
      assert [%{name: :value, type: :be64, offset: 0, size: 8, endian: :big}] = be64.fields

      assert {:ok, <<0, 53>>} = Schema.encode(:be16, 53)
      assert {:ok, 53} = Schema.decode(:be16, <<0, 53>>)

      assert {:ok, <<1, 187>>} = Schema.encode(:be16, 443)
      assert {:ok, 443} = Schema.decode(:be16, <<1, 187>>)

      assert {:ok, <<0x01, 0x02, 0x03, 0x04>>} = Schema.encode(:be32, 0x0102_0304)
      assert {:ok, 0x0102_0304} = Schema.decode(:be32, <<0x01, 0x02, 0x03, 0x04>>)

      assert {:ok, <<0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08>>} =
               Schema.encode(:be64, 0x0102_0304_0506_0708)

      assert {:ok, 0x0102_0304_0506_0708} =
               Schema.decode(:be64, <<0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08>>)
    end

    test "rejects out-of-range and non-integer inputs and invalid binary sizes" do
      assert {:error, {:out_of_range, :u8, -1}} = Schema.encode(:u8, -1)
      assert {:error, {:out_of_range, :u8, 256}} = Schema.encode(:u8, 256)
      assert {:error, {:out_of_range, :u16, 65_536}} = Schema.encode(:u16, 65_536)
      assert {:error, {:out_of_range, :be16, -1}} = Schema.encode(:be16, -1)
      assert {:error, {:out_of_range, :be16, 65_536}} = Schema.encode(:be16, 65_536)
      assert {:error, {:out_of_range, :be32, 0x1_0000_0000}} = Schema.encode(:be32, 0x1_0000_0000)
      assert {:error, {:out_of_range, :i32, -2_147_483_649}} = Schema.encode(:i32, -2_147_483_649)
      assert {:error, {:out_of_range, :i32, 2_147_483_648}} = Schema.encode(:i32, 2_147_483_648)
      assert {:error, {:out_of_range, :u64, -1}} = Schema.encode(:u64, -1)

      assert {:error, {:invalid_value, :u32, "42"}} = Schema.encode(:u32, "42")
      assert {:error, {:invalid_value, :be16, 53.0}} = Schema.encode(:be16, 53.0)

      assert {:error, {:invalid_byte_size, %{expected: 4, actual: 2}}} =
               Schema.decode(:u32, <<1, 2>>)

      assert {:error, {:invalid_binary, <<1::1>>}} = Schema.decode(:u8, <<1::1>>)
      assert {:error, {:invalid_binary, 123}} = Schema.decode(:u8, 123)
    end
  end

  describe "network primitive codecs" do
    test "encodes and decodes :ipv4 from tuple, string, binary, and u32" do
      expected = <<192, 0, 2, 10>>

      assert {:ok, ^expected} = Schema.encode(:ipv4, {192, 0, 2, 10})
      assert {:ok, ^expected} = Schema.encode(:ipv4, "192.0.2.10")
      assert {:ok, ^expected} = Schema.encode(:ipv4, <<192, 0, 2, 10>>)
      assert {:ok, ^expected} = Schema.encode(:ipv4, 0xC000_020A)

      assert {:ok, {192, 0, 2, 10}} = Schema.decode(:ipv4, expected)
      assert "192.0.2.10" = Schema.format_ipv4({192, 0, 2, 10})
      assert "192.0.2.10" = Schema.format_ipv4(expected)
      assert "192.0.2.10" = Schema.format_ipv4(0xC000_020A)

      assert {:error, {:invalid_ipv4, _}} = Schema.encode(:ipv4, "192.0.2.256")
      assert {:error, {:invalid_ipv4, _}} = Schema.encode(:ipv4, "10.0.1")
      assert {:error, {:invalid_ipv4, _}} = Schema.encode(:ipv4, "1.2")
      assert {:error, {:invalid_ipv4, _}} = Schema.encode(:ipv4, "010.0.0.1")
      assert {:error, {:invalid_ipv4, _}} = Schema.encode(:ipv4, "192.0.2.1 ")
      assert {:error, {:invalid_ipv4, _}} = Schema.encode(:ipv4, {192, 0, 2, 256})
      assert {:error, {:invalid_ipv4, _}} = Schema.encode(:ipv4, -1)
      assert {:error, {:invalid_ipv4, _}} = Schema.encode(:ipv4, 0x1_0000_0000)
      assert {:error, {:invalid_ipv4, _}} = Schema.encode(:ipv4, <<1, 2, 3>>)
    end

    test "encodes and decodes :ipv6 from tuple, RFC 5952 string, 16-char string, and raw 16-byte binary" do
      loopback_bin = <<0::120, 1::8>>
      assert {:ok, ^loopback_bin} = Schema.encode(:ipv6, "::1")
      assert {:ok, ^loopback_bin} = Schema.encode(:ipv6, {0, 0, 0, 0, 0, 0, 0, 1})
      assert {:ok, ^loopback_bin} = Schema.encode(:ipv6, loopback_bin)
      assert {:ok, {0, 0, 0, 0, 0, 0, 0, 1}} = Schema.decode(:ipv6, loopback_bin)
      assert "::1" = Schema.format_ipv6({0, 0, 0, 0, 0, 0, 0, 1})
      assert "::1" = Schema.format_ipv6(loopback_bin)

      # Exact 16-character ASCII IPv6 string must parse as IPv6 text rather than raw ASCII bytes
      sixteen_char_ip = "2001:db8::1234:5"
      assert byte_size(sixteen_char_ip) == 16
      assert {:ok, encoded} = Schema.encode(:ipv6, sixteen_char_ip)
      assert {:ok, {0x2001, 0x0DB8, 0, 0, 0, 0, 0x1234, 5}} = Schema.decode(:ipv6, encoded)
      assert "2001:db8::1234:5" = Schema.format_ipv6(encoded)

      # Invalid IPv6 inputs
      assert {:error, {:invalid_ipv6, _}} = Schema.encode(:ipv6, "192.0.2.1")
      assert {:error, {:invalid_ipv6, _}} = Schema.encode(:ipv6, "2001:db8:::1")
      assert {:error, {:invalid_ipv6, _}} = Schema.encode(:ipv6, {0, 0, 0, 0, 0, 0, 0, 0x10000})
      assert {:error, {:invalid_ipv6, _}} = Schema.encode(:ipv6, <<1, 2, 3>>)
    end

    test "encodes and decodes :mac from tuple, string, and 6-byte binary" do
      expected = <<0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF>>

      assert {:ok, ^expected} = Schema.encode(:mac, {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF})
      assert {:ok, ^expected} = Schema.encode(:mac, "aa:bb:cc:dd:ee:ff")
      assert {:ok, ^expected} = Schema.encode(:mac, "AA:BB:CC:DD:EE:FF")
      assert {:ok, ^expected} = Schema.encode(:mac, expected)

      assert {:ok, {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}} = Schema.decode(:mac, expected)
      assert "aa:bb:cc:dd:ee:ff" = Schema.format_mac({0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF})
      assert "aa:bb:cc:dd:ee:ff" = Schema.format_mac(expected)

      assert {:error, {:invalid_mac, _}} = Schema.encode(:mac, "aa:bb:cc:dd:ee")
      assert {:error, {:invalid_mac, _}} = Schema.encode(:mac, "gg:bb:cc:dd:ee:ff")
      assert {:error, {:invalid_mac, _}} = Schema.encode(:mac, "a:b:c:d:e:f")
      assert {:error, {:invalid_mac, _}} = Schema.encode(:mac, {0, 1, 2, 3, 4, 256})
      assert {:error, {:invalid_mac, _}} = Schema.encode(:mac, <<1, 2, 3, 4, 5>>)
    end

    test "encodes :lpm_ipv4 with strict CIDR validation and host-bit masking" do
      assert Schema.byte_size(:lpm_ipv4) == 8

      # /8 masks lower 24 host bits
      assert {:ok, <<8::little-unsigned-32, 10, 0, 0, 0>>} =
               Schema.encode(:lpm_ipv4, "10.1.2.3/8")

      assert {:ok, <<8::little-unsigned-32, 10, 0, 0, 0>>} =
               Schema.encode(:lpm_ipv4, {{10, 1, 2, 3}, 8})

      assert {:ok, {{10, 0, 0, 0}, 8}} =
               Schema.decode(:lpm_ipv4, <<8::little-unsigned-32, 10, 0, 0, 0>>)

      assert "10.0.0.0/8" = Schema.format_lpm_ipv4({{10, 0, 0, 0}, 8})

      # /25 keeps only top bit of fourth octet
      assert {:ok, <<25::little-unsigned-32, 198, 51, 100, 128>>} =
               Schema.encode(:lpm_ipv4, "198.51.100.255/25")

      # /0 masks all 32 bits to 0.0.0.0
      assert {:ok, <<0::little-unsigned-32, 0, 0, 0, 0>>} =
               Schema.encode(:lpm_ipv4, "203.0.113.42/0")

      # /32 preserves all 32 bits
      assert {:ok, <<32::little-unsigned-32, 203, 0, 113, 42>>} =
               Schema.encode(:lpm_ipv4, "203.0.113.42/32")

      # Tuple form accepts IPv4 string, binary, or u32
      assert {:ok, <<16::little-unsigned-32, 192, 0, 0, 0>>} =
               Schema.encode(:lpm_ipv4, {"192.0.2.99", 16})

      # Rejects invalid CIDRs and prefix lengths
      assert {:error, {:invalid_lpm_ipv4, _}} = Schema.encode(:lpm_ipv4, "10.0.0.0/33")
      assert {:error, {:invalid_lpm_ipv4, _}} = Schema.encode(:lpm_ipv4, "10.0.0.0/-1")
      assert {:error, {:invalid_lpm_ipv4, _}} = Schema.encode(:lpm_ipv4, "10.0.0.0/08")
      assert {:error, {:invalid_lpm_ipv4, _}} = Schema.encode(:lpm_ipv4, "10.0.0.0")
      assert {:error, {:invalid_lpm_ipv4, _}} = Schema.encode(:lpm_ipv4, "10.0.0/8")
      assert {:error, {:invalid_lpm_ipv4, _}} = Schema.encode(:lpm_ipv4, "10.0.0.0/8/16")
      assert {:error, {:invalid_lpm_ipv4, _}} = Schema.encode(:lpm_ipv4, {{10, 0, 0, 0}, 33})
      assert {:error, {:invalid_lpm_ipv4, _}} = Schema.encode(:lpm_ipv4, {{10, 0, 0, 0}, -1})

      # Rejects out-of-range prefixlen when decoding corrupt bytes
      assert {:error, {:invalid_lpm_prefixlen, 33}} =
               Schema.decode(:lpm_ipv4, <<33::little-unsigned-32, 10, 0, 0, 0>>)
    end

    test "validates {:bytes, n} strictly by default and supports explicit zero-padding" do
      assert {:ok, "abcd"} = Schema.encode({:bytes, 4}, "abcd")
      assert {:ok, "abcd"} = Schema.decode({:bytes, 4}, "abcd")

      assert {:error, {:invalid_byte_length, %{expected: 4, actual: 2}}} =
               Schema.encode({:bytes, 4}, "ab")

      assert {:ok, <<"ab", 0, 0>>} = Schema.encode({:bytes, 4}, "ab", pad: true)

      # Never silently truncates oversized binary even with pad: true
      assert {:error, {:invalid_byte_length, %{expected: 4, actual: 5}}} =
               Schema.encode({:bytes, 4}, "abcde", pad: true)

      assert {:error, {:invalid_bytes_length, 0}} = Schema.compile({:bytes, 0})
      assert {:error, {:invalid_bytes_length, -4}} = Schema.compile({:bytes, -4})
    end
  end

  describe "zero-padding composite structs, tuples, and compile-time usability" do
    test "packs mixed-alignment struct with zero padding bytes and exact field offsets" do
      schema = Schema.compile!(flags: :u8, dport: :be16, src: :ipv4, packets: :u64)

      assert schema.byte_size == 15
      assert Schema.byte_size(schema) == 15

      assert schema.fields == [
               %{name: :flags, type: :u8, offset: 0, size: 1, endian: :little},
               %{name: :dport, type: :be16, offset: 1, size: 2, endian: :big},
               %{name: :src, type: :ipv4, offset: 3, size: 4, endian: :big},
               %{name: :packets, type: :u64, offset: 7, size: 8, endian: :little}
             ]

      assert {:ok, %{name: :dport, offset: 1, size: 2, type: :be16, endian: :big}} =
               Schema.field_offset(schema, :dport)

      assert {:ok, %{name: :packets, offset: 7, size: 8, type: :u64, endian: :little}} =
               Schema.field_offset(schema, :packets)

      assert {:error, {:unknown_field, :missing}} = Schema.field_offset(schema, :missing)

      bin = Schema.encode!(schema, %{flags: 3, dport: 443, src: "198.51.100.7", packets: 42})
      assert byte_size(bin) == 15
      assert bin == <<3, 1, 187, 198, 51, 100, 7, 42::little-unsigned-64>>

      # Keyword list input produces identical bytes
      assert ^bin =
               Schema.encode!(schema, flags: 3, dport: 443, src: {198, 51, 100, 7}, packets: 42)

      assert {:ok, %{flags: 3, dport: 443, src: {198, 51, 100, 7}, packets: 42}} =
               Schema.decode(schema, bin)
    end

    test "supports default 0 for omitted numeric struct fields only when defaults: true" do
      schema = @compile_time_stats
      assert schema.byte_size == 24

      assert {:error, {:missing_field, :last_seen_ns}} =
               Schema.encode(schema, %{packets: 10, bytes: 640})

      assert {:ok, bin} = Schema.encode(schema, %{packets: 10}, defaults: true)
      assert {:ok, %{packets: 10, bytes: 0, last_seen_ns: 0}} = Schema.decode(schema, bin)

      # Non-numeric fields still fail when omitted even with defaults: true
      net_struct = Schema.compile!(ip: :ipv4, count: :u64)
      assert {:error, {:missing_field, :ip}} = Schema.encode(net_struct, %{}, defaults: true)

      # Unknown fields and duplicate keyword fields are rejected
      assert {:error, {:unknown_fields, [:typo]}} =
               Schema.encode(schema, %{packets: 1, bytes: 2, last_seen_ns: 3, typo: 4})

      assert {:error, {:duplicate_field, :packets}} =
               Schema.encode(schema, packets: 1, packets: 2, bytes: 3, last_seen_ns: 4)
    end

    test "packs 5-tuple flow key with zero padding and round-trips cleanly" do
      flow = @compile_time_flow
      assert flow.byte_size == 13

      assert {:ok, %{name: 0, type: :ipv4, offset: 0, size: 4, endian: :big}} =
               Schema.field_offset(flow, 0)

      assert {:ok, %{name: 2, type: :be16, offset: 8, size: 2, endian: :big}} =
               Schema.field_offset(flow, 2)

      assert {:ok, %{name: 4, type: :u8, offset: 12, size: 1, endian: :little}} =
               Schema.field_offset(flow, 4)

      bin = Schema.encode!(flow, {"192.0.2.1", "198.51.100.2", 51_820, 443, 17})

      assert bin ==
               <<192, 0, 2, 1, 198, 51, 100, 2, 51_820::big-unsigned-16, 443::big-unsigned-16,
                 17>>

      assert {:ok, {{192, 0, 2, 1}, {198, 51, 100, 2}, 51_820, 443, 17}} =
               Schema.decode(flow, bin)

      assert {:error, {:invalid_tuple_arity, %{expected: 5, actual: 2}}} =
               Schema.encode(flow, {"192.0.2.1", 53})

      assert {:error, {:invalid_tuple_value, [1, 2, 3, 4, 5]}} =
               Schema.encode(flow, [1, 2, 3, 4, 5])
    end

    test "supports nested composite schemas and nested field_offset paths" do
      nested = Schema.compile!(flow: {:ipv4, :be16}, stats: [packets: :u64, bytes: :u64])
      assert nested.byte_size == 22

      assert {:ok, %{name: 1, type: :be16, offset: 4, size: 2, endian: :big}} =
               Schema.field_offset(nested, [:flow, 1])

      assert {:ok, %{name: :bytes, type: :u64, offset: 14, size: 8, endian: :little}} =
               Schema.field_offset(nested, [:stats, :bytes])

      bin =
        Schema.encode!(nested, %{flow: {"203.0.113.5", 53}, stats: %{packets: 7}}, defaults: true)

      assert {:ok, %{flow: {{203, 0, 113, 5}, 53}, stats: %{packets: 7, bytes: 0}}} =
               Schema.decode(nested, bin)
    end

    test "rejects malformed composite schema specs" do
      assert {:error, :empty_struct_schema} = Schema.compile([])
      assert {:error, :empty_tuple_schema} = Schema.compile({})
      assert {:error, {:duplicate_field_name, :a}} = Schema.compile(a: :u32, a: :u64)
      assert {:error, {:unknown_type, :f32}} = Schema.compile(:f32)
      assert {:error, {:invalid_schema_spec, %{a: :u32}}} = Schema.compile(%{a: :u32})
      assert_raise ArgumentError, fn -> Schema.compile!(:bogus) end
    end
  end

  describe "deterministic fingerprinting, MapSpec, compatibility, and diff" do
    test "produces deterministic SHA-256 fingerprints sensitive to layout, names, and endianness" do
      s1 = Schema.compile!(a: :u16, b: :u32)
      s2 = Schema.compile!(a: :u16, b: :u32)
      s_be = Schema.compile!(a: :be16, b: :u32)
      s_reordered = Schema.compile!(b: :u32, a: :u16)
      s_renamed = Schema.compile!(x: :u16, b: :u32)

      assert byte_size(s1.fingerprint) == 32
      assert s1.fingerprint == s2.fingerprint
      assert s1.fingerprint != s_be.fingerprint
      assert s1.fingerprint != s_reordered.fingerprint
      assert s1.fingerprint != s_renamed.fingerprint
    end

    test "validates MapSpec for standard maps, arrays, lpm_trie, and power-of-two ringbuf" do
      rb = Schema.map_spec("events", :ringbuf, max_entries: 262_144)
      assert %MapSpec{name: "events", type: :ringbuf, max_entries: 262_144, flags: 0} = rb
      assert rb.key.byte_size == 0
      assert rb.value.byte_size == 0
      assert byte_size(rb.fingerprint) == 32

      assert_raise ArgumentError, fn ->
        Schema.map_spec("events", :ringbuf, max_entries: 3000)
      end

      assert_raise ArgumentError, fn ->
        Schema.map_spec("events", :ringbuf, max_entries: 0)
      end

      assert_raise ArgumentError, fn ->
        Schema.map_spec("events", :ringbuf, max_entries: 4096, key: :u32)
      end

      # Array defaults key to :u32 and rejects non-4-byte keys
      arr = Schema.map_spec(:pkt_cnt, :percpu_array, value: :u64, max_entries: 4)
      assert arr.name == "pkt_cnt"
      assert arr.key.spec == :u32
      assert arr.key.byte_size == 4

      assert_raise ArgumentError, fn ->
        Schema.map_spec("bad_arr", :array, key: :u64, value: :u64, max_entries: 4)
      end

      # LPM trie requires > 4-byte key
      lpm =
        Schema.map_spec("cidrs", :lpm_trie,
          key: :lpm_ipv4,
          value: :u8,
          max_entries: 1024,
          flags: 1
        )

      assert lpm.key.byte_size == 8
      assert lpm.flags == 1

      assert_raise ArgumentError, fn ->
        Schema.map_spec("bad_lpm", :lpm_trie, key: :u32, value: :u8, max_entries: 16)
      end
    end

    test "checks exact kernel immutability contract and computes structured diffs" do
      v1 =
        Schema.map_spec("flow_stats", :lru_hash,
          key: {:ipv4, :be16},
          value: [packets: :u64, bytes: :u64],
          max_entries: 1024
        )

      v1_copy =
        Schema.map_spec("flow_stats", :lru_hash,
          key: {:ipv4, :be16},
          value: [packets: :u64, bytes: :u64],
          max_entries: 1024
        )

      assert Schema.compatible_for_reuse?(v1, v1_copy)
      assert Schema.diff(v1, v1_copy) == :identical

      # Resize max_entries breaks reuse compatibility
      v_resized =
        Schema.map_spec("flow_stats", :lru_hash,
          key: {:ipv4, :be16},
          value: [packets: :u64, bytes: :u64],
          max_entries: 4096
        )

      refute Schema.compatible_for_reuse?(v1, v_resized)
      assert {:changed, %{max_entries: {1024, 4096}}} = Schema.diff(v1, v_resized)

      # Additive struct value field
      v_added =
        Schema.map_spec("flow_stats", :lru_hash,
          key: {:ipv4, :be16},
          value: [packets: :u64, bytes: :u64, drops: :u64],
          max_entries: 1024
        )

      refute Schema.compatible_for_reuse?(v1, v_added)

      assert {:changed,
              %{
                value_size: {16, 24},
                value: %{
                  kind: :struct,
                  added_fields: [
                    %{name: :drops, type: :u64, offset: 16, size: 8, endian: :little}
                  ],
                  removed_fields: [],
                  changed_fields: [],
                  reordered: false
                }
              }} = Schema.diff(v1, v_added)

      # Same kernel byte sizes but different endianness: compatible_for_reuse? checks kernel
      # geometry while diff detects semantic key drift
      v_le_port =
        Schema.map_spec("flow_stats", :lru_hash,
          key: {:ipv4, :u16},
          value: [packets: :u64, bytes: :u64],
          max_entries: 1024
        )

      assert Schema.compatible_for_reuse?(v1, v_le_port)

      assert {:changed, %{key: %{old_spec: {:ipv4, :be16}, new_spec: {:ipv4, :u16}}}} =
               Schema.diff(v1, v_le_port)

      # Flags and type changes
      v_flags =
        Schema.map_spec("flow_stats", :lru_hash,
          key: {:ipv4, :be16},
          value: [packets: :u64, bytes: :u64],
          max_entries: 1024,
          flags: 1
        )

      refute Schema.compatible_for_reuse?(v1, v_flags)
      assert {:changed, %{flags: {0, 1}}} = Schema.diff(v1, v_flags)

      v_hash =
        Schema.map_spec("flow_stats", :hash,
          key: {:ipv4, :be16},
          value: [packets: :u64, bytes: :u64],
          max_entries: 1024
        )

      refute Schema.compatible_for_reuse?(v1, v_hash)
      assert {:changed, %{type: {:lru_hash, :hash}}} = Schema.diff(v1, v_hash)
    end
  end

  describe "bool, fixed NUL-terminated string, and fixed array types" do
    test "encodes and decodes :bool" do
      assert Schema.byte_size(:bool) == 1
      assert {:ok, <<1>>} = Schema.encode(:bool, true)
      assert {:ok, <<0>>} = Schema.encode(:bool, false)
      assert {:ok, true} = Schema.decode(:bool, <<1>>)
      assert {:ok, true} = Schema.decode(:bool, <<42>>)
      assert {:ok, false} = Schema.decode(:bool, <<0>>)
      assert {:error, {:invalid_value, :bool, 1}} = Schema.encode(:bool, 1)
    end

    test "encodes and decodes {:string, n} reserving at least one NUL byte" do
      assert Schema.byte_size({:string, 16}) == 16
      assert {:ok, encoded} = Schema.encode({:string, 16}, "curl")
      assert byte_size(encoded) == 16
      assert encoded == "curl" <> :binary.copy(<<0>>, 12)
      assert {:ok, "curl"} = Schema.decode({:string, 16}, encoded)

      # Trims at first NUL byte even if trailing garbage exists after NUL
      assert {:ok, "ok"} = Schema.decode({:string, 8}, <<"ok", 0, "junk", 99>>)
      assert {:ok, ""} = Schema.decode({:string, 4}, <<0, 0, 0, 0>>)

      # Exact n - 1 characters succeeds; n characters rejected
      assert {:ok, max_bin} = Schema.encode({:string, 5}, "abcd")
      assert max_bin == <<"abcd", 0>>
      assert {:error, {:string_too_long, 5, 4}} = Schema.encode({:string, 5}, "abcde")
      assert {:error, :embedded_nul} = Schema.encode({:string, 8}, <<"ab", 0, "c">>)
      assert {:error, {:invalid_value, {:string, 8}, 123}} = Schema.encode({:string, 8}, 123)
      assert {:error, _} = Schema.compile({:string, 0})
    end

    test "encodes and decodes {:array, elem_type, n} with zero-fill" do
      spec = {:array, :u16, 4}
      assert Schema.byte_size(spec) == 8

      assert {:ok, bin} = Schema.encode(spec, [80, 443])
      assert bin == <<80::little-16, 443::little-16, 0::little-16, 0::little-16>>
      assert {:ok, [80, 443, 0, 0]} = Schema.decode(spec, bin)

      assert {:ok, full_bin} = Schema.encode(spec, [22, 80, 443, 8443])
      assert {:ok, [22, 80, 443, 8443]} = Schema.decode(spec, full_bin)

      assert {:error, {:array_too_long, 5, 4}} = Schema.encode(spec, [1, 2, 3, 4, 5])

      assert {:error, {:invalid_array_value, ^spec, :not_a_list}} =
               Schema.encode(spec, :not_a_list)

      # Nested arrays of big-endian ports and IPv4s
      ip_arr = {:array, :ipv4, 2}
      assert Schema.byte_size(ip_arr) == 8
      assert {:ok, ip_bin} = Schema.encode(ip_arr, ["192.0.2.1"])
      assert ip_bin == <<192, 0, 2, 1, 0, 0, 0, 0>>
      assert {:ok, [{192, 0, 2, 1}, {0, 0, 0, 0}]} = Schema.decode(ip_arr, ip_bin)
    end

    test "supports :bool, {:string, n}, and {:array, elem, n} inside structs and distinct fingerprints" do
      cfg_spec = [
        enabled: :bool,
        target_comm: {:string, 16},
        ports: {:array, :be16, 3}
      ]

      assert Schema.byte_size(cfg_spec) == 1 + 16 + 6
      assert {:ok, %{offset: 0, size: 1, type: :bool}} = Schema.field_offset(cfg_spec, :enabled)

      assert {:ok, %{offset: 1, size: 16, type: {:string, 16}}} =
               Schema.field_offset(cfg_spec, :target_comm)

      assert {:ok, %{offset: 17, size: 6, type: {:array, :be16, 3}}} =
               Schema.field_offset(cfg_spec, :ports)

      assert {:ok, %{offset: 19, size: 2, type: :be16}} =
               Schema.field_offset(cfg_spec, [:ports, 1])

      val = %{enabled: true, target_comm: "beam.smp", ports: [80, 443]}
      assert {:ok, bin} = Schema.encode(cfg_spec, val)
      assert {:ok, decoded} = Schema.decode(cfg_spec, bin)
      assert decoded == %{enabled: true, target_comm: "beam.smp", ports: [80, 443, 0]}

      # {:string, 16} and {:bytes, 16} have identical byte size but distinct fingerprints
      assert Schema.compile!({:string, 16}).fingerprint !=
               Schema.compile!({:bytes, 16}).fingerprint

      assert Schema.compile!(:bool).fingerprint != Schema.compile!(:u8).fingerprint

      assert Schema.compile!({:array, :u8, 4}).fingerprint !=
               Schema.compile!({:bytes, 4}).fingerprint
    end
  end
end
