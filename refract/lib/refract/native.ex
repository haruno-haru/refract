defmodule Refract.Native do
  @moduledoc false

  @on_load :load_nif

  def load_nif do
    case :os.type() do
      {:unix, :linux} ->
        :erlang.load_nif(String.to_charlist(nif_path()), 0)

      _other ->
        :ok
    end
  end

  defp nif_path do
    fallback = Path.expand("../../priv/refract_nif", __DIR__)

    case :code.priv_dir(:refract) do
      {:error, _} ->
        fallback

      dir ->
        candidate = Path.join(List.to_string(dir), "refract_nif")
        if File.exists?(candidate <> ".so"), do: candidate, else: fallback
    end
  end

  def probe_capabilities, do: :erlang.nif_error(:nif_not_loaded)

  def object_open_mem(_elf_bin, _opts), do: :erlang.nif_error(:nif_not_loaded)
  def object_close(_obj), do: :erlang.nif_error(:nif_not_loaded)
  def map_reuse_fd(_obj, _map_name, _fd_or_source), do: :erlang.nif_error(:nif_not_loaded)
  def object_load(_obj), do: :erlang.nif_error(:nif_not_loaded)

  def prog_fd(_obj, _prog_name), do: :erlang.nif_error(:nif_not_loaded)
  def prog_set_autoload(_obj, _prog_name, _autoload), do: :erlang.nif_error(:nif_not_loaded)

  def prog_set_attach_target(_obj, _prog_name, _target_prog_fd, _func_name),
    do: :erlang.nif_error(:nif_not_loaded)

  def object_globals_info(_obj), do: :erlang.nif_error(:nif_not_loaded)
  def map_initial_value(_obj, _map_name), do: :erlang.nif_error(:nif_not_loaded)
  def map_set_initial_value(_obj, _map_name, _data), do: :erlang.nif_error(:nif_not_loaded)

  def attach_xdp(_obj, _prog_name, _ifindex), do: :erlang.nif_error(:nif_not_loaded)

  def attach_xdp_opts(_obj, _prog_name, _ifindex, _mode_or_flags),
    do: :erlang.nif_error(:nif_not_loaded)

  def attach_tcx(_obj, _prog_name, _ifindex, _direction), do: :erlang.nif_error(:nif_not_loaded)

  def attach_tcx_opts(_obj, _prog_name, _ifindex, _direction, _position, _relative),
    do: :erlang.nif_error(:nif_not_loaded)

  def attach_tracepoint(_obj, _prog_name, _category, _name),
    do: :erlang.nif_error(:nif_not_loaded)

  def attach_cgroup(_obj, _prog_name, _cgroup_path), do: :erlang.nif_error(:nif_not_loaded)
  def attach_auto(_obj, _prog_name), do: :erlang.nif_error(:nif_not_loaded)
  def attach_kprobe(_obj, _prog_name, _func_name, _opts), do: :erlang.nif_error(:nif_not_loaded)

  def attach_uprobe(_obj, _prog_name, _pid, _binary_path, _opts),
    do: :erlang.nif_error(:nif_not_loaded)

  def attach_raw_tracepoint(_obj, _prog_name, _tp_name), do: :erlang.nif_error(:nif_not_loaded)
  def link_read_iter(_link, _max_bytes), do: :erlang.nif_error(:nif_not_loaded)

  def link_update_program(_link, _obj, _prog_name), do: :erlang.nif_error(:nif_not_loaded)
  def link_destroy(_link), do: :erlang.nif_error(:nif_not_loaded)
  def link_pin(_link, _path), do: :erlang.nif_error(:nif_not_loaded)
  def link_unpin(_link, _path_or_nil), do: :erlang.nif_error(:nif_not_loaded)
  def link_open_pinned(_path), do: :erlang.nif_error(:nif_not_loaded)
  def link_pin_path(_link), do: :erlang.nif_error(:nif_not_loaded)

  def num_possible_cpus, do: :erlang.nif_error(:nif_not_loaded)

  def map_fd(_obj, _map_name), do: :erlang.nif_error(:nif_not_loaded)
  def map_info(_obj, _map_name), do: :erlang.nif_error(:nif_not_loaded)
  def map_lookup(_obj, _map_name, _key), do: :erlang.nif_error(:nif_not_loaded)
  def map_update(_obj, _map_name, _key, _value, _flags), do: :erlang.nif_error(:nif_not_loaded)
  def map_delete(_obj, _map_name, _key), do: :erlang.nif_error(:nif_not_loaded)
  def map_lookup_percpu(_obj, _map_name, _key), do: :erlang.nif_error(:nif_not_loaded)
  def map_lookup_percpu_sum_u64(_obj, _map_name, _key), do: :erlang.nif_error(:nif_not_loaded)

  def map_update_percpu(_obj, _map_name, _key, _values, _flags),
    do: :erlang.nif_error(:nif_not_loaded)

  def map_pin(_obj, _map_name, _path), do: :erlang.nif_error(:nif_not_loaded)
  def map_unpin(_obj, _map_name, _path), do: :erlang.nif_error(:nif_not_loaded)
  def map_open_pinned(_path), do: :erlang.nif_error(:nif_not_loaded)

  def pinned_map_close(_pmap), do: :erlang.nif_error(:nif_not_loaded)
  def pinned_map_fd(_pmap), do: :erlang.nif_error(:nif_not_loaded)
  def pinned_map_info(_pmap), do: :erlang.nif_error(:nif_not_loaded)
  def pinned_map_lookup(_pmap, _key), do: :erlang.nif_error(:nif_not_loaded)
  def pinned_map_update(_pmap, _key, _value, _flags), do: :erlang.nif_error(:nif_not_loaded)
  def pinned_map_delete(_pmap, _key), do: :erlang.nif_error(:nif_not_loaded)
  def pinned_map_lookup_percpu(_pmap, _key), do: :erlang.nif_error(:nif_not_loaded)
  def pinned_map_lookup_percpu_sum_u64(_pmap, _key), do: :erlang.nif_error(:nif_not_loaded)

  def pinned_map_update_percpu(_pmap, _key, _values, _flags),
    do: :erlang.nif_error(:nif_not_loaded)

  def map_put_prog(_obj, _map_name, _slot, _prog_ref), do: :erlang.nif_error(:nif_not_loaded)
  def pinned_map_put_prog(_pmap, _slot, _prog_ref), do: :erlang.nif_error(:nif_not_loaded)

  def map_lookup_batch(_obj, _map_name, _batch_size, _max_entries),
    do: :erlang.nif_error(:nif_not_loaded)

  def pinned_map_lookup_batch(_pmap, _batch_size, _max_entries),
    do: :erlang.nif_error(:nif_not_loaded)

  def ringbuf_open(_obj, _map_name), do: :erlang.nif_error(:nif_not_loaded)
  def ringbuf_open_pinned(_pmap), do: :erlang.nif_error(:nif_not_loaded)
  def ringbuf_map_fd(_rb), do: :erlang.nif_error(:nif_not_loaded)
  def ringbuf_select(_rb, _ref), do: :erlang.nif_error(:nif_not_loaded)
  def ringbuf_consume(_rb, _max_events), do: :erlang.nif_error(:nif_not_loaded)
  def ringbuf_consume_packed(_rb, _max_events, _max_bytes), do: :erlang.nif_error(:nif_not_loaded)
  def ringbuf_close(_rb), do: :erlang.nif_error(:nif_not_loaded)

  def enable_runtime_stats, do: :erlang.nif_error(:nif_not_loaded)
  def disable_runtime_stats(_guard), do: :erlang.nif_error(:nif_not_loaded)

  def prog_info(_obj, _prog_name), do: :erlang.nif_error(:nif_not_loaded)
  def prog_info_by_id(_id), do: :erlang.nif_error(:nif_not_loaded)
  def prog_dump(_obj, _prog_name), do: :erlang.nif_error(:nif_not_loaded)
  def prog_dump_by_id(_id), do: :erlang.nif_error(:nif_not_loaded)
  def prog_test_run(_obj, _prog_name, _data_in, _opts), do: :erlang.nif_error(:nif_not_loaded)
  def link_info(_link), do: :erlang.nif_error(:nif_not_loaded)
  def link_info_by_id(_id), do: :erlang.nif_error(:nif_not_loaded)

  def list_prog_ids, do: :erlang.nif_error(:nif_not_loaded)
  def list_link_ids, do: :erlang.nif_error(:nif_not_loaded)
  def list_map_ids, do: :erlang.nif_error(:nif_not_loaded)

  def if_nametoindex(_ifname), do: :erlang.nif_error(:nif_not_loaded)
  def memfd_write(_name, _data), do: :erlang.nif_error(:nif_not_loaded)
  def memfd_close(_memfd), do: :erlang.nif_error(:nif_not_loaded)
end
