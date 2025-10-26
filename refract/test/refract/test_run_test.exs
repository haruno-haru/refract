defmodule Refract.TestRunTest do
  use ExUnit.Case, async: true

  alias Refract.TestRun

  test "decode_xdp_action/1 decodes XDP codes 0..4 and wraps unknown codes as {:raw, n}" do
    assert TestRun.decode_xdp_action(0) == :aborted
    assert TestRun.decode_xdp_action(1) == :drop
    assert TestRun.decode_xdp_action(2) == :pass
    assert TestRun.decode_xdp_action(3) == :tx
    assert TestRun.decode_xdp_action(4) == :redirect
    assert TestRun.decode_xdp_action(5) == {:raw, 5}
    assert TestRun.decode_xdp_action(255) == {:raw, 255}
    assert TestRun.decode_xdp_action(0xFFFF_FFFF) == {:raw, 0xFFFF_FFFF}
  end

  test "clamp_data_out_size/2 adds 256B headroom and caps at 1 MiB" do
    assert TestRun.clamp_data_out_size(64) == 320
    assert TestRun.clamp_data_out_size(64, 128) == 320
    assert TestRun.clamp_data_out_size(64, 2048) == 2048
    assert TestRun.clamp_data_out_size(64, 4 * 1024 * 1024) == 1_048_576
    assert TestRun.clamp_data_out_size(1_048_500, 0) == 1_048_576
  end

  test "normalize_opts/1 validates keyword lists and maps" do
    assert TestRun.normalize_opts([]) == %{}
    assert TestRun.normalize_opts(%{}) == %{}

    assert TestRun.normalize_opts(repeat: 100, data_out_size: 4096, cpu: 2) == %{
             repeat: 100,
             data_out_size: 4096,
             cpu: 2
           }

    assert TestRun.normalize_opts(%{repeat: 1, data_out_size: 2_000_000, cpu: nil}) == %{
             repeat: 1,
             data_out_size: 1_048_576,
             cpu: nil
           }

    assert_raise ArgumentError, fn -> TestRun.normalize_opts(repeat: 0) end
    assert_raise ArgumentError, fn -> TestRun.normalize_opts(repeat: -1) end
    assert_raise ArgumentError, fn -> TestRun.normalize_opts(repeat: 2_147_483_648) end
    assert_raise ArgumentError, fn -> TestRun.normalize_opts(data_out_size: -1) end
    assert_raise ArgumentError, fn -> TestRun.normalize_opts(cpu: -1) end
    assert_raise ArgumentError, fn -> TestRun.normalize_opts(unknown_opt: true) end
  end

  test "run/4 rejects oversized input buffers exceeding 1 MiB before calling NIF" do
    huge = :binary.copy(<<0>>, 1_048_577)
    assert {:error, :bad_size} = TestRun.run(make_ref(), "xdp_prog", huge)
  end
end
