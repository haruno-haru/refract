defmodule Refract.RingBufTest do
  use ExUnit.Case, async: true

  alias Refract.RingBuf

  test "decode_packed/1 decodes empty, single, zero-length, and multi-sample binaries" do
    assert [] = RingBuf.decode_packed(<<>>)

    packed =
      <<3::little-unsigned-32, "abc", 0::little-unsigned-32, 8::little-unsigned-32,
        42::little-64>>

    assert ["abc", <<>>, <<42::little-64>>] = RingBuf.decode_packed(packed)
  end

  test "fold_packed/3 reduces samples in order without intermediate list allocation" do
    samples = for i <- 1..100, do: <<i::little-64>>

    packed =
      samples
      |> Enum.map(fn s -> <<byte_size(s)::little-unsigned-32, s::binary>> end)
      |> IO.iodata_to_binary()

    {count, sum} =
      RingBuf.fold_packed(packed, {0, 0}, fn <<v::little-64>>, {c, acc} ->
        {c + 1, acc + v}
      end)

    assert count == 100
    assert sum == 5050
  end

  test "decode_packed/1 and fold_packed/3 reject truncated or malformed frames" do
    assert_raise ArgumentError, fn ->
      RingBuf.decode_packed(<<1, 2, 3>>)
    end

    assert_raise ArgumentError, fn ->
      RingBuf.decode_packed(<<10::little-unsigned-32, "short">>)
    end

    assert_raise ArgumentError, fn ->
      RingBuf.fold_packed(<<8::little-unsigned-32, "1234">>, 0, fn _, acc -> acc + 1 end)
    end
  end

  test "consume/2 and consume_packed/2 validate positive bounds" do
    assert_raise ArgumentError, fn ->
      RingBuf.consume(:dummy, max_events: 0)
    end

    assert_raise ArgumentError, fn ->
      RingBuf.consume(:dummy, max_events: -5)
    end

    assert_raise ArgumentError, fn ->
      RingBuf.consume_packed(:dummy, max_events: 0)
    end

    assert_raise ArgumentError, fn ->
      RingBuf.consume_packed(:dummy, max_bytes: 0)
    end
  end
end
