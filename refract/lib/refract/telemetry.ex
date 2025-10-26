defmodule Refract.Telemetry do
  @moduledoc """
  Live kernel BPF introspection and `BPF_STATS_RUN_TIME` telemetry controls.
  """

  alias Refract.Native

  @doc """
  Enables kernel `BPF_STATS_RUN_TIME` collection and returns an RAII guard
  resource. Stats automatically disable when the guard is disabled or garbage
  collected.
  """
  def enable_runtime_stats do
    Native.enable_runtime_stats()
  end

  @doc """
  Explicitly closes a runtime stats guard resource.
  """
  def disable_runtime_stats(guard) do
    Native.disable_runtime_stats(guard)
  end

  @doc """
  Returns `bpftool`-parity program metadata (`id`, `tag`, `name`, `type`,
  `run_cnt`, `run_time_ns`, `verified_insns`, `xlated_prog_len`,
  `jited_prog_len`, `btf_id`, `map_ids`, etc.) for a loaded program.
  """
  def prog_info(object, prog_name) when is_binary(prog_name) do
    Native.prog_info(object, prog_name)
  end

  @doc """
  Returns program metadata by kernel program ID.
  """
  def prog_info_by_id(id) when is_integer(id) and id >= 0 do
    Native.prog_info_by_id(id)
  end

  @doc """
  Dumps the kernel-translated eBPF instructions (`xlated`) and native JIT
  machine code (`jited`) for a loaded program via `bpf_prog_get_info_by_fd`.
  """
  def prog_dump(object, prog_name) when is_binary(prog_name) do
    Native.prog_dump(object, prog_name)
  end

  @doc """
  Dumps `xlated` and `jited` program binaries by kernel program ID.
  """
  def prog_dump_by_id(id) when is_integer(id) and id >= 0 do
    Native.prog_dump_by_id(id)
  end

  @doc """
  Executes a loaded eBPF program directly via `BPF_PROG_TEST_RUN`.

  Delegates to `Refract.TestRun.run/4`.
  """
  defdelegate prog_test_run(object, prog_name, data_in, opts \\ []),
    to: Refract.TestRun,
    as: :run

  @doc """
  Returns link metadata (`id`, `type`, `type_id`, `prog_id`) for a link
  resource.
  """
  def link_info(link) do
    Native.link_info(link)
  end

  @doc """
  Returns link metadata by kernel link ID.
  """
  def link_info_by_id(id) when is_integer(id) and id >= 0 do
    Native.link_info_by_id(id)
  end

  @doc """
  Lists all active kernel BPF program IDs via `bpf_prog_get_next_id`.
  """
  def list_prog_ids do
    Native.list_prog_ids()
  end

  @doc """
  Lists all active kernel BPF link IDs via `bpf_link_get_next_id`.
  """
  def list_link_ids do
    Native.list_link_ids()
  end

  @doc """
  Lists all active kernel BPF map IDs via `bpf_map_get_next_id`.
  """
  def list_map_ids do
    Native.list_map_ids()
  end
end
