defmodule Refract.MapTest do
  use ExUnit.Case, async: true

  alias Refract.Map, as: BpfMap

  test "lpm_ipv4_key/1 and lpm_ipv4_key/2 encode little-endian prefixlen and mask host bits" do
    assert BpfMap.lpm_ipv4_key("10.0.0.0/8") == <<8::32-little, 10, 0, 0, 0>>
    assert BpfMap.lpm_ipv4_key({10, 0, 0, 0}, 8) == <<8::32-little, 10, 0, 0, 0>>
    assert BpfMap.lpm_ipv4_key({{10, 0, 0, 0}, 8}) == <<8::32-little, 10, 0, 0, 0>>
    assert BpfMap.lpm_ipv4_key("10.1.2.3", 8) == <<8::32-little, 10, 0, 0, 0>>

    # Host-bit masking across byte and non-byte boundaries
    assert BpfMap.lpm_ipv4_key("10.1.2.3/8") == <<8::32-little, 10, 0, 0, 0>>
    assert BpfMap.lpm_ipv4_key("172.31.255.1/12") == <<12::32-little, 172, 16, 0, 0>>
    assert BpfMap.lpm_ipv4_key("172.31.255.1/20") == <<20::32-little, 172, 31, 240, 0>>
    assert BpfMap.lpm_ipv4_key("192.168.1.200/25") == <<25::32-little, 192, 168, 1, 128>>
    assert BpfMap.lpm_ipv4_key("255.255.255.255/0") == <<0::32-little, 0, 0, 0, 0>>
    assert BpfMap.lpm_ipv4_key("192.168.1.42/32") == <<32::32-little, 192, 168, 1, 42>>
    assert BpfMap.lpm_ipv4_key({192, 168, 1, 200}, 25) == <<25::32-little, 192, 168, 1, 128>>
    assert BpfMap.lpm_ipv4_key({255, 255, 255, 255}, 0) == <<0::32-little, 0, 0, 0, 0>>
  end

  test "lpm_ipv4_key and parse_cidr strictly reject malformed CIDRs and invalid prefix lengths" do
    bad_cidrs = [
      "",
      "10.0.0.0",
      "10.0.0.0/",
      "10.0.0.0/33",
      "10.0.0.0/-1",
      "10.0.0.0/08",
      "10.0.0.0/+8",
      "10.0.0.0/8/8",
      "10.0.0.256/8",
      "010.0.0.0/8",
      "10.1/8",
      " 10.0.0.0/8",
      "10.0.0.0/8 ",
      "10.0.0.0/abc",
      "10.0.0.0\0/8",
      "::1/128",
      nil,
      123
    ]

    for bad <- bad_cidrs do
      assert {:error, :invalid_cidr} = BpfMap.parse_cidr(bad)

      assert_raise ArgumentError, fn ->
        BpfMap.lpm_ipv4_key(bad)
      end
    end

    assert_raise ArgumentError, fn -> BpfMap.lpm_ipv4_key({10, 0, 0, 0}, -1) end
    assert_raise ArgumentError, fn -> BpfMap.lpm_ipv4_key({10, 0, 0, 0}, 33) end
    assert_raise ArgumentError, fn -> BpfMap.lpm_ipv4_key({256, 0, 0, 0}, 8) end
    assert_raise ArgumentError, fn -> BpfMap.lpm_ipv4_key({-1, 0, 0, 0}, 8) end
    assert_raise ArgumentError, fn -> BpfMap.lpm_ipv4_key("10.0.0.256", 8) end
  end

  test "decode_lpm_ipv4_key/1 and format_lpm_ipv4_key/1 round-trip valid keys and reject bad keys" do
    key = BpfMap.lpm_ipv4_key("192.168.10.99/24")
    assert {:ok, {{192, 168, 10, 0}, 24}} = BpfMap.decode_lpm_ipv4_key(key)
    assert {:ok, "192.168.10.0/24"} = BpfMap.format_lpm_ipv4_key(key)

    assert {:error, :invalid_lpm_ipv4_key} =
             BpfMap.decode_lpm_ipv4_key(<<33::32-little, 10, 0, 0, 0>>)

    assert {:error, :invalid_lpm_ipv4_key} =
             BpfMap.decode_lpm_ipv4_key(<<8::32-little, 10, 0, 0>>)

    assert {:error, :invalid_lpm_ipv4_key} = BpfMap.decode_lpm_ipv4_key(<<>>)

    assert {:error, :invalid_lpm_ipv4_key} =
             BpfMap.format_lpm_ipv4_key(<<33::32-little, 10, 0, 0, 0>>)
  end

  test "put_cidr/4, lookup_cidr/3, and delete_cidr/3 reject malformed CIDRs before calling NIF" do
    dummy = make_ref()

    assert {:error, :invalid_cidr} =
             BpfMap.put_cidr(dummy, "cidrs", "10.0.0.0/33", <<1::32-little>>)

    assert {:error, :invalid_cidr} = BpfMap.put_cidr(dummy, "cidrs", "10.0.0.0", <<1::32-little>>)
    assert {:error, :invalid_cidr} = BpfMap.lookup_cidr(dummy, "cidrs", "10.0.0.0/33")
    assert {:error, :invalid_cidr} = BpfMap.lookup_cidr(dummy, "cidrs", "not-an-ip")
    assert {:error, :invalid_cidr} = BpfMap.delete_cidr(dummy, "cidrs", "10.0.0.0")
    assert {:error, :invalid_cidr} = BpfMap.delete_cidr(dummy, "cidrs", "10.0.0.0/33")
  end

  test "compute_fill_ratio/2 and dump/3 option validation handle boundary cases cleanly" do
    assert BpfMap.compute_fill_ratio(0, 0) == %{entries: 0, max_entries: 0, fill_ratio: 0.0}
    assert BpfMap.compute_fill_ratio(0, 100) == %{entries: 0, max_entries: 100, fill_ratio: 0.0}

    assert BpfMap.compute_fill_ratio(25, 100) == %{
             entries: 25,
             max_entries: 100,
             fill_ratio: 0.25
           }

    assert BpfMap.compute_fill_ratio(100, 100) == %{
             entries: 100,
             max_entries: 100,
             fill_ratio: 1.0
           }

    # max_entries: 0 short-circuits cleanly without invoking NIF
    assert {:ok, []} = BpfMap.dump(make_ref(), "tbl", max_entries: 0)
    assert {:ok, []} = BpfMap.dump(make_ref(), max_entries: 0)

    assert_raise ArgumentError, fn -> BpfMap.dump(make_ref(), "tbl", batch_size: 0) end
    assert_raise ArgumentError, fn -> BpfMap.dump(make_ref(), "tbl", batch_size: 65_537) end
    assert_raise ArgumentError, fn -> BpfMap.dump(make_ref(), "tbl", max_entries: -1) end
  end
end
