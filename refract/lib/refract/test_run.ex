defmodule Refract.TestRun do
  @moduledoc """
  Direct Linux `BPF_PROG_TEST_RUN` execution for loaded eBPF programs.

  Executes a loaded program directly inside the kernel with synthetic input
  packet bytes and returns the raw return code, decoded XDP action, average
  execution duration in nanoseconds, and modified output packet bytes.
  """

  alias Refract.Native

  @max_repeat 2_147_483_647
  @max_data_size 1_048_576
  @out_headroom 256

  @type xdp_action :: :aborted | :drop | :pass | :tx | :redirect | {:raw, non_neg_integer()}

  @type result :: %{
          retval: non_neg_integer(),
          action: xdp_action(),
          duration_ns: non_neg_integer(),
          data_out: binary()
        }

  @doc """
  Runs `prog_name` on loaded `object` via `bpf_prog_test_run_opts`.

  Options (keyword list or map):
    * `:repeat` - positive integer repetition count (default `1`)
    * `:data_out_size` - requested output buffer size in bytes (clamped to
      `max(byte_size(data_in) + 256, requested)`, capped at 1 MiB)
    * `:cpu` - optional non-negative target CPU index (`BPF_F_TEST_RUN_ON_CPU`)
  """
  @spec run(reference(), binary(), binary(), keyword() | map()) ::
          {:ok, result()} | {:error, term()}
  def run(object, prog_name, data_in, opts \\ [])
      when is_binary(prog_name) and is_binary(data_in) and (is_list(opts) or is_map(opts)) do
    if byte_size(data_in) > @max_data_size do
      {:error, :bad_size}
    else
      opts_map = normalize_opts(opts)
      Native.prog_test_run(object, prog_name, data_in, opts_map)
    end
  end

  @doc """
  Decodes an integer XDP return value into its symbolic action atom or
  `{:raw, retval}` for non-XDP return codes.
  """
  @spec decode_xdp_action(non_neg_integer()) :: xdp_action()
  def decode_xdp_action(0), do: :aborted
  def decode_xdp_action(1), do: :drop
  def decode_xdp_action(2), do: :pass
  def decode_xdp_action(3), do: :tx
  def decode_xdp_action(4), do: :redirect
  def decode_xdp_action(n) when is_integer(n) and n >= 0, do: {:raw, n}

  @doc """
  Decodes an integer `cgroup_skb` return value (`1` = `:pass`, `0` = `:drop`)
  into its symbolic action atom or `{:raw, retval}`.
  """
  @spec decode_cgroup_skb_action(non_neg_integer()) :: :pass | :drop | {:raw, non_neg_integer()}
  def decode_cgroup_skb_action(1), do: :pass
  def decode_cgroup_skb_action(0), do: :drop
  def decode_cgroup_skb_action(n) when is_integer(n) and n >= 0, do: {:raw, n}

  @doc """
  Computes the clamped output buffer size matching the NIF allocation rules:
  `min(1 MiB, max(data_in_size + 256, requested))`.
  """
  @spec clamp_data_out_size(non_neg_integer(), non_neg_integer()) :: non_neg_integer()
  def clamp_data_out_size(data_in_size, requested \\ 0)
      when is_integer(data_in_size) and data_in_size >= 0 and
             is_integer(requested) and requested >= 0 do
    min(@max_data_size, max(data_in_size + @out_headroom, requested))
  end

  @doc """
  Validates and normalizes `run/4` options into a map passed to the NIF.
  """
  @spec normalize_opts(keyword() | map()) :: map()
  def normalize_opts(opts) when is_list(opts) do
    opts
    |> Enum.into(%{})
    |> normalize_opts()
  end

  def normalize_opts(opts) when is_map(opts) do
    Enum.reduce(opts, %{}, fn
      {:repeat, n}, acc when is_integer(n) and n >= 1 and n <= @max_repeat ->
        Map.put(acc, :repeat, n)

      {:repeat, other}, _acc ->
        raise ArgumentError,
              "invalid :repeat option (expected 1..#{@max_repeat}): #{inspect(other)}"

      {:data_out_size, sz}, acc when is_integer(sz) and sz >= 0 ->
        Map.put(acc, :data_out_size, min(sz, @max_data_size))

      {:data_out_size, other}, _acc ->
        raise ArgumentError,
              "invalid :data_out_size option (expected non-negative integer): #{inspect(other)}"

      {:cpu, nil}, acc ->
        Map.put(acc, :cpu, nil)

      {:cpu, cpu}, acc when is_integer(cpu) and cpu >= 0 ->
        Map.put(acc, :cpu, cpu)

      {:cpu, other}, _acc ->
        raise ArgumentError,
              "invalid :cpu option (expected non-negative integer or nil): #{inspect(other)}"

      {unknown, _val}, _acc ->
        raise ArgumentError, "unknown Refract.TestRun option: #{inspect(unknown)}"
    end)
  end
end
