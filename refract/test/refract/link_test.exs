defmodule Refract.LinkTest do
  use ExUnit.Case, async: true

  alias Refract.Link

  test "attach_xdp_with_runner/3 auto mode prefers native and falls back to generic on unsupported" do
    # Native succeeds immediately without touching generic
    parent = self()

    assert {:ok, :native_link} =
             Link.attach_xdp_with_runner(4, [mode: :auto], fn mode ->
               send(parent, {:tried, mode})
               {:ok, :native_link}
             end)

    assert_received {:tried, :native}
    refute_received {:tried, :generic}

    # Native fails with :eopnotsupp / :enotsup / :einval -> falls back cleanly to :generic
    for fallback_err <- [:eopnotsupp, :enotsup, :einval] do
      assert {:ok, :generic_link} =
               Link.attach_xdp_with_runner(7, [mode: :auto], fn
                 :native ->
                   send(parent, {:tried, fallback_err, :native})
                   {:error, fallback_err}

                 :generic ->
                   send(parent, {:tried, fallback_err, :generic})
                   {:ok, :generic_link}
               end)

      assert_received {:tried, ^fallback_err, :native}
      assert_received {:tried, ^fallback_err, :generic}
    end
  end

  test "attach_xdp_with_runner/3 enforces exclusive xdp_busy guard without silent overwrite" do
    parent = self()

    # Exclusive auto mode does NOT fall back when native reports :ebusy or :eexist
    for busy_err <- [:ebusy, :eexist] do
      assert {:error, {:xdp_busy, msg}} =
               Link.attach_xdp_with_runner(12, [mode: :auto, exclusive: true], fn mode ->
                 send(parent, {:busy_tried, busy_err, mode})
                 {:error, busy_err}
               end)

      assert msg =~ "ifindex 12"
      assert_received {:busy_tried, ^busy_err, :native}
      refute_received {:busy_tried, ^busy_err, :generic}
    end

    # Exclusive auto mode maps fallback generic :ebusy to :xdp_busy
    assert {:error, {:xdp_busy, msg}} =
             Link.attach_xdp_with_runner(9, [mode: :auto], fn
               :native -> {:error, :eopnotsupp}
               :generic -> {:error, :ebusy}
             end)

    assert msg =~ "ifindex 9"

    # Explicit native mode does NOT fall back on :eopnotsupp
    assert {:error, :eopnotsupp} =
             Link.attach_xdp_with_runner(5, [mode: :native], fn
               :native -> {:error, :eopnotsupp}
               :generic -> flunk("explicit :native mode must not fall back to :generic")
             end)

    # Explicit generic mode invokes :generic directly
    assert {:ok, :skb_link} =
             Link.attach_xdp_with_runner(5, [mode: :generic], fn
               :generic -> {:ok, :skb_link}
               other -> flunk("unexpected mode #{inspect(other)}")
             end)

    # Non-exclusive mode preserves raw :ebusy
    assert {:error, :ebusy} =
             Link.attach_xdp_with_runner(5, [mode: :native, exclusive: false], fn
               :native -> {:error, :ebusy}
             end)
  end

  test "attach_xdp/4 and attach_tcx/5 validate options before invoking NIF" do
    dummy = make_ref()

    assert {:error, {:invalid_xdp_mode, :bogus}} =
             Link.attach_xdp(dummy, "xdp_prog", 1, mode: :bogus)

    assert {:error, {:invalid_xdp_exclusive, :yes}} =
             Link.attach_xdp(dummy, "xdp_prog", 1, exclusive: :yes)

    assert {:error, {:invalid_xdp_option, :unknown}} =
             Link.attach_xdp(dummy, "xdp_prog", 1, unknown: true)

    assert {:error, {:invalid_tcx_position, :middle}} =
             Link.attach_tcx(dummy, "tcx_prog", 1, :ingress, position: :middle)

    assert {:error, {:invalid_tcx_option, :unknown}} =
             Link.attach_tcx(dummy, "tcx_prog", 1, :egress, unknown: true)
  end

  test "normalize_tcx_opts/1 accepts :first, :last, {:before, ref|fd}, and {:after, ref|fd}" do
    anchor_ref = make_ref()

    assert {:ok, {:last, nil}} = Link.normalize_tcx_opts([])
    assert {:ok, {:first, nil}} = Link.normalize_tcx_opts(position: :first)
    assert {:ok, {:last, nil}} = Link.normalize_tcx_opts(position: :last)

    assert {:ok, {:before, ^anchor_ref}} =
             Link.normalize_tcx_opts(position: {:before, anchor_ref})

    assert {:ok, {:after, ^anchor_ref}} = Link.normalize_tcx_opts(position: {:after, anchor_ref})
    assert {:ok, {:before, 42}} = Link.normalize_tcx_opts(position: {:before, 42})
    assert {:ok, {:after, 99}} = Link.normalize_tcx_opts(position: {:after, 99})

    assert {:error, {:invalid_tcx_position, {:before, 0}}} =
             Link.normalize_tcx_opts(position: {:before, 0})

    assert {:error, {:invalid_tcx_position, {:after, -3}}} =
             Link.normalize_tcx_opts(position: {:after, -3})

    assert {:error, {:invalid_tcx_position, {:before, "bad"}}} =
             Link.normalize_tcx_opts(position: {:before, "bad"})

    assert {:error, {:invalid_tcx_option, :bad}} =
             Link.normalize_tcx_opts(bad: :opt)
  end
end
