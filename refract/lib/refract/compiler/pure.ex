defmodule Refract.Compiler.Pure do
  @moduledoc """
  Zero-clang pure-Elixir eBPF ISA v3 + ELF64 + `.BTF` + `.BTF.ext` compiler.

  Emits standards-compliant little-endian ELF64 (`EM_BPF`) relocatable objects
  containing:

    * Executable program section (for example `xdp`, `tcx/ingress`, `tracepoint/...`)
    * `license` section (without a leading dot, matching libbpf requirements)
    * Optional `.maps` section and `.rel<prog>` `R_BPF_64_64` relocations
    * Valid `.BTF` type graph (BTF-defined maps, `DATASEC(".maps")`, `FUNC`) and
      minimal `.BTF.ext` `func_info` record so the kernel assigns a live `btf_id`
      with no spurious callee-saved register spills.
  """

  import Bitwise

  # ELF64 constants
  @et_rel 1
  @em_bpf 247
  @sht_progbits 1
  @sht_symtab 2
  @sht_strtab 3
  @sht_rel 9
  @shf_write 0x1
  @shf_alloc 0x2
  @shf_execinstr 0x4
  @shf_info_link 0x40
  @r_bpf_64_64 1

  # ELF symbol binding/type
  @stb_global 1
  @stt_object 1
  @stt_func 2

  # BTF constants
  @btf_magic 0xEB9F
  @btf_kind_int 1
  @btf_kind_ptr 2
  @btf_kind_array 3
  @btf_kind_struct 4
  @btf_kind_func 12
  @btf_kind_func_proto 13
  @btf_kind_var 14
  @btf_kind_datasec 15
  @btf_int_signed 1
  @btf_func_global 1
  @btf_var_global_allocated 1

  # Map type IDs from <linux/bpf.h>
  @map_types %{
    hash: 1,
    array: 2,
    prog_array: 3,
    perf_event_array: 4,
    percpu_hash: 5,
    percpu_array: 6,
    lru_hash: 9,
    ringbuf: 27
  }

  # Helper IDs from <linux/bpf.h>
  @helpers %{
    map_lookup_elem: 1,
    map_update_elem: 2,
    map_delete_elem: 3,
    ktime_get_ns: 5,
    ringbuf_reserve: 131,
    ringbuf_submit: 132,
    ringbuf_discard: 133
  }

  @registers %{
    r0: 0,
    r1: 1,
    r2: 2,
    r3: 3,
    r4: 4,
    r5: 5,
    r6: 6,
    r7: 7,
    r8: 8,
    r9: 9,
    r10: 10
  }

  @doc """
  Compiles a program specification map into a valid ELF64 eBPF binary.

  Specification keys:
    * `:section` - ELF section name (default `"xdp"`)
    * `:name` - program function name (default `"xdp_prog"`)
    * `:license` - license string (default `"GPL"`)
    * `:maps` - list of map specs: `%{name: ..., type: :array | :percpu_array | :hash | :percpu_hash | :ringbuf, max_entries: n, key_type: :u32, value_type: :u64}`
    * `:instructions` - list of eBPF instructions and `{:label, atom}` markers
  """
  def compile(spec) when is_map(spec) do
    case compile_timed(spec) do
      {:ok, elf, _elapsed_us} -> {:ok, elf}
      {:error, _} = err -> err
    end
  end

  @doc """
  Compiles a program specification map and returns `{:ok, elf_bin, elapsed_us}`.
  """
  def compile_timed(spec) when is_map(spec) do
    t0 = System.monotonic_time(:microsecond)
    section = Map.get(spec, :section, "xdp")
    prog_name = Map.get(spec, :name, "xdp_prog")
    license = Map.get(spec, :license, "GPL")
    maps = Map.get(spec, :maps, [])
    instructions = Map.fetch!(spec, :instructions)

    with {:ok, code_bin, map_relocs} <- assemble(instructions, maps) do
      elf = build_elf(section, prog_name, license, maps, code_bin, map_relocs)
      elapsed_us = System.monotonic_time(:microsecond) - t0
      {:ok, elf, elapsed_us}
    end
  end

  @doc """
  Builds a ready-to-load XDP program in pure Elixir that counts packets in a
  BTF-defined `BPF_MAP_TYPE_ARRAY` or `BPF_MAP_TYPE_PERCPU_ARRAY` map
  (`key: u32`, `value: u64`) and returns `XDP_PASS` (2) by default.

  Options:
    * `:name` - program name (default `"pure_xdp_counter"`)
    * `:map_name` - counter map name (default `"pkt_cnt"`)
    * `:action` - XDP return code (default `2` for `XDP_PASS`)
    * `:max_entries` - map capacity (default `1`)
    * `:key_index` - counter array index (default `0`)
    * `:percpu` - when `true` (or `map_type: :percpu_array`), uses
      `BPF_MAP_TYPE_PERCPU_ARRAY` (6) with lock-free load-add-store increments
      instead of `BPF_ATOMIC`
  """
  def xdp_packet_counter(opts \\ []) do
    prog_name = Keyword.get(opts, :name, "pure_xdp_counter")
    map_name = Keyword.get(opts, :map_name, "pkt_cnt")
    action = Keyword.get(opts, :action, 2)
    max_entries = Keyword.get(opts, :max_entries, 1)
    key_index = Keyword.get(opts, :key_index, 0)

    percpu =
      Keyword.get(opts, :percpu, false) or
        Keyword.get(opts, :map_type) == :percpu_array

    map_type = if percpu, do: :percpu_array, else: :array

    inc_insns =
      if percpu do
        [
          {:ldx_mem, :dw, :r1, :r0, 0},
          {:add64, :r1, 1},
          {:stx_mem, :dw, :r0, :r1, 0}
        ]
      else
        [
          {:mov64, :r1, 1},
          {:atomic_add64, :r0, 0, :r1}
        ]
      end

    spec = %{
      section: "xdp",
      name: prog_name,
      license: "GPL",
      maps: [
        %{
          name: map_name,
          type: map_type,
          max_entries: max_entries,
          key_type: :u32,
          value_type: :u64
        }
      ],
      instructions:
        [
          {:mov32, :r1, key_index},
          {:stx_mem, :w, :r10, :r1, -4},
          {:mov64, :r2, :r10},
          {:add64, :r2, -4},
          {:ld_map_fd, :r1, map_name},
          {:call, :map_lookup_elem},
          {:jeq64, :r0, 0, :done}
        ] ++
          inc_insns ++
          [
            {:label, :done},
            {:mov32, :r0, action},
            :exit
          ]
    }

    compile_timed(spec)
  end

  @doc """
  Convenience wrapper for `xdp_packet_counter/1` using a lock-free
  `BPF_MAP_TYPE_PERCPU_ARRAY` counter map.
  """
  def xdp_percpu_packet_counter(opts \\ []) do
    opts
    |> Keyword.put(:percpu, true)
    |> xdp_packet_counter()
  end

  @doc """
  Builds a minimal pure-Elixir XDP program returning `action` (default `XDP_PASS = 2`).
  """
  def xdp_return(opts \\ []) do
    prog_name = Keyword.get(opts, :name, "pure_xdp_pass")
    action = Keyword.get(opts, :action, 2)

    compile_timed(%{
      section: "xdp",
      name: prog_name,
      license: "GPL",
      maps: [],
      instructions: [
        {:mov32, :r0, action},
        :exit
      ]
    })
  end

  # ==================== eBPF ISA v3 Assembler ====================

  defp assemble(instructions, maps) do
    map_names = MapSet.new(maps, & &1.name)

    # Pass 1: assign instruction indices (each normal insn = 1 slot, ld_map_fd = 2 slots)
    {labels, _total_slots} =
      Enum.reduce(instructions, {%{}, 0}, fn
        {:label, name}, {lbls, slot} ->
          {Map.put(lbls, name, slot), slot}

        {:ld_map_fd, _dst, _map_name}, {lbls, slot} ->
          {lbls, slot + 2}

        {:ld_imm64, _dst, _imm64}, {lbls, slot} ->
          {lbls, slot + 2}

        _insn, {lbls, slot} ->
          {lbls, slot + 1}
      end)

    # Pass 2: encode bytes and collect map relocations
    result =
      Enum.reduce_while(instructions, {[], [], 0}, fn
        {:label, _name}, acc ->
          {:cont, acc}

        {:ld_map_fd, dst, map_name}, {bins, rels, slot} ->
          if MapSet.member?(map_names, map_name) do
            d = reg!(dst)
            bin = encode_ld_imm64(d, 0, 0)
            rel = %{offset: slot * 8, map_name: map_name}
            {:cont, {[bin | bins], [rel | rels], slot + 2}}
          else
            {:halt, {:error, {:unknown_map, map_name}}}
          end

        {:ld_imm64, dst, imm64}, {bins, rels, slot} when is_integer(imm64) ->
          bin = encode_ld_imm64(reg!(dst), 0, imm64)
          {:cont, {[bin | bins], rels, slot + 2}}

        insn, {bins, rels, slot} ->
          case encode_insn(insn, slot, labels) do
            {:ok, bin} -> {:cont, {[bin | bins], rels, slot + 1}}
            {:error, _} = err -> {:halt, err}
          end
      end)

    case result do
      {:error, _} = err ->
        err

      {bins, rels, _slots} ->
        {:ok, bins |> Enum.reverse() |> IO.iodata_to_binary(), Enum.reverse(rels)}
    end
  end

  defp encode_insn(:exit, _slot, _labels), do: {:ok, insn8(0x95, 0, 0, 0, 0)}

  defp encode_insn({:call, helper}, _slot, _labels) when is_atom(helper) do
    case Map.fetch(@helpers, helper) do
      {:ok, id} -> {:ok, insn8(0x85, 0, 0, 0, id)}
      :error -> {:error, {:unknown_helper, helper}}
    end
  end

  defp encode_insn({:call, id}, _slot, _labels) when is_integer(id),
    do: {:ok, insn8(0x85, 0, 0, 0, id)}

  # ALU64 / ALU32
  defp encode_insn({:mov64, dst, src}, _s, _l) when is_atom(src),
    do: {:ok, insn8(0xBF, reg!(dst), reg!(src), 0, 0)}

  defp encode_insn({:mov64, dst, imm}, _s, _l) when is_integer(imm),
    do: {:ok, insn8(0xB7, reg!(dst), 0, 0, imm)}

  defp encode_insn({:mov32, dst, src}, _s, _l) when is_atom(src),
    do: {:ok, insn8(0xBC, reg!(dst), reg!(src), 0, 0)}

  defp encode_insn({:mov32, dst, imm}, _s, _l) when is_integer(imm),
    do: {:ok, insn8(0xB4, reg!(dst), 0, 0, imm)}

  defp encode_insn({:add64, dst, src}, _s, _l) when is_atom(src),
    do: {:ok, insn8(0x0F, reg!(dst), reg!(src), 0, 0)}

  defp encode_insn({:add64, dst, imm}, _s, _l) when is_integer(imm),
    do: {:ok, insn8(0x07, reg!(dst), 0, 0, imm)}

  defp encode_insn({:sub64, dst, src}, _s, _l) when is_atom(src),
    do: {:ok, insn8(0x1F, reg!(dst), reg!(src), 0, 0)}

  defp encode_insn({:sub64, dst, imm}, _s, _l) when is_integer(imm),
    do: {:ok, insn8(0x17, reg!(dst), 0, 0, imm)}

  defp encode_insn({:add32, dst, src}, _s, _l) when is_atom(src),
    do: {:ok, insn8(0x0C, reg!(dst), reg!(src), 0, 0)}

  defp encode_insn({:add32, dst, imm}, _s, _l) when is_integer(imm),
    do: {:ok, insn8(0x04, reg!(dst), 0, 0, imm)}

  defp encode_insn({:sub32, dst, src}, _s, _l) when is_atom(src),
    do: {:ok, insn8(0x1C, reg!(dst), reg!(src), 0, 0)}

  defp encode_insn({:sub32, dst, imm}, _s, _l) when is_integer(imm),
    do: {:ok, insn8(0x14, reg!(dst), 0, 0, imm)}

  defp encode_insn({:and64, dst, imm}, _s, _l) when is_integer(imm),
    do: {:ok, insn8(0x57, reg!(dst), 0, 0, imm)}

  defp encode_insn({:or64, dst, imm}, _s, _l) when is_integer(imm),
    do: {:ok, insn8(0x47, reg!(dst), 0, 0, imm)}

  defp encode_insn({:xor64, dst, imm}, _s, _l) when is_integer(imm),
    do: {:ok, insn8(0xA7, reg!(dst), 0, 0, imm)}

  defp encode_insn({:lsh64, dst, imm}, _s, _l) when is_integer(imm),
    do: {:ok, insn8(0x67, reg!(dst), 0, 0, imm)}

  defp encode_insn({:rsh64, dst, imm}, _s, _l) when is_integer(imm),
    do: {:ok, insn8(0x77, reg!(dst), 0, 0, imm)}

  # Memory load/store and atomic add
  defp encode_insn({:ldx_mem, sz, dst, src, off}, _s, _l),
    do: {:ok, insn8(ldx_op!(sz), reg!(dst), reg!(src), off, 0)}

  defp encode_insn({:stx_mem, sz, dst, src, off}, _s, _l),
    do: {:ok, insn8(stx_op!(sz), reg!(dst), reg!(src), off, 0)}

  defp encode_insn({:st_mem, sz, dst, off, imm}, _s, _l),
    do: {:ok, insn8(st_op!(sz), reg!(dst), 0, off, imm)}

  defp encode_insn({:atomic_add64, dst, off, src}, _s, _l),
    do: {:ok, insn8(0xDB, reg!(dst), reg!(src), off, 0)}

  defp encode_insn({:atomic_add32, dst, off, src}, _s, _l),
    do: {:ok, insn8(0xC3, reg!(dst), reg!(src), off, 0)}

  # Jumps
  defp encode_insn({:ja, label}, slot, labels) do
    with {:ok, rel} <- label_rel_offset(label, slot, labels) do
      {:ok, insn8(0x05, 0, 0, rel, 0)}
    end
  end

  defp encode_insn({op, dst, rhs, label}, slot, labels)
       when op in [:jeq64, :jne64, :jgt64, :jge64, :jlt64, :jle64] do
    with {:ok, rel} <- label_rel_offset(label, slot, labels) do
      {imm_op, reg_op} = jmp_ops!(op)

      if is_atom(rhs) do
        {:ok, insn8(reg_op, reg!(dst), reg!(rhs), rel, 0)}
      else
        {:ok, insn8(imm_op, reg!(dst), 0, rel, rhs)}
      end
    end
  end

  defp encode_insn(other, _slot, _labels), do: {:error, {:unsupported_instruction, other}}

  defp label_rel_offset(label, slot, labels) do
    case Map.fetch(labels, label) do
      {:ok, target} -> {:ok, target - slot - 1}
      :error -> {:error, {:unknown_label, label}}
    end
  end

  defp insn8(opcode, dst, src, off, imm) do
    regs = ((src &&& 0xF) <<< 4) ||| (dst &&& 0xF)
    <<opcode::8, regs::8, off::little-signed-16, imm::little-signed-32>>
  end

  defp encode_ld_imm64(dst, src, imm64) do
    lo = imm64 &&& 0xFFFF_FFFF
    hi = imm64 >>> 32 &&& 0xFFFF_FFFF
    regs = ((src &&& 0xF) <<< 4) ||| (dst &&& 0xF)
    <<0x18::8, regs::8, 0::little-16, lo::little-unsigned-32, 0::8, 0::8, 0::little-16,
      hi::little-unsigned-32>>
  end

  defp reg!(r), do: Map.fetch!(@registers, r)

  defp ldx_op!(:b), do: 0x71
  defp ldx_op!(:h), do: 0x69
  defp ldx_op!(:w), do: 0x61
  defp ldx_op!(:dw), do: 0x79

  defp stx_op!(:b), do: 0x73
  defp stx_op!(:h), do: 0x6B
  defp stx_op!(:w), do: 0x63
  defp stx_op!(:dw), do: 0x7B

  defp st_op!(:b), do: 0x72
  defp st_op!(:h), do: 0x6A
  defp st_op!(:w), do: 0x62
  defp st_op!(:dw), do: 0x7A

  defp jmp_ops!(:jeq64), do: {0x15, 0x1D}
  defp jmp_ops!(:jne64), do: {0x55, 0x5D}
  defp jmp_ops!(:jgt64), do: {0x25, 0x2D}
  defp jmp_ops!(:jge64), do: {0x35, 0x3D}
  defp jmp_ops!(:jlt64), do: {0xA5, 0xAD}
  defp jmp_ops!(:jle64), do: {0xB5, 0xBD}

  # ==================== BTF & BTF.ext Builder ====================

  defp build_btf(prog_sec_name, prog_name, license_len, maps) do
    # String table always starts with NUL byte at offset 0
    st = %{bin: <<0>>, map: %{"" => 0}}
    types = []
    next_id = 1

    # Base integer types
    {st, int_off} = btf_str(st, "int")
    {id_int, types, next_id} = btf_add_int(types, next_id, int_off, 4, @btf_int_signed, 32)

    {st, u32_off} = btf_str(st, "__u32")
    {id_u32, types, next_id} = btf_add_int(types, next_id, u32_off, 4, 0, 32)

    {st, u64_off} = btf_str(st, "__u64")
    {id_u64, types, next_id} = btf_add_int(types, next_id, u64_off, 8, 0, 64)

    {st, u8_off} = btf_str(st, "__u8")
    {id_u8, types, next_id} = btf_add_int(types, next_id, u8_off, 1, 0, 8)

    {st, char_off} = btf_str(st, "char")
    {id_char, types, next_id} = btf_add_int(types, next_id, char_off, 1, @btf_int_signed, 8)

    {st, arr_sz_off} = btf_str(st, "__ARRAY_SIZE_TYPE__")
    {id_arr_sz, types, next_id} = btf_add_int(types, next_id, arr_sz_off, 4, 0, 32)

    # Void pointer for ctx argument
    {id_void_ptr, types, next_id} = btf_add_ptr(types, next_id, 0)

    # Program FUNC_PROTO + FUNC
    {st, ctx_off} = btf_str(st, "ctx")

    {id_proto, types, next_id} =
      btf_add_func_proto(types, next_id, id_int, [{ctx_off, id_void_ptr}])

    {st, prog_off} = btf_str(st, prog_name)
    {id_func, types, next_id} = btf_add_func(types, next_id, prog_off, id_proto, @btf_func_global)
    {st, prog_sec_btf_off} = btf_str(st, prog_sec_name)

    # License VAR + DATASEC("license")
    {id_lic_arr, types, next_id} = btf_add_array(types, next_id, id_char, id_arr_sz, license_len)
    {st, lic_var_off} = btf_str(st, "_license")

    {id_lic_var, types, next_id} =
      btf_add_var(types, next_id, lic_var_off, id_lic_arr, @btf_var_global_allocated)

    {st, lic_sec_off} = btf_str(st, "license")

    {_id_lic_sec, types, next_id} =
      btf_add_datasec(types, next_id, lic_sec_off, license_len, [{id_lic_var, 0, license_len}])

    base_types = %{u8: id_u8, u32: id_u32, u64: id_u64, int: id_int}

    # BTF-defined maps (if any)
    {st, types, _next_id, map_layout} =
      if maps == [] do
        {st, types, next_id, []}
      else
        {st, types, next_id, var_entries, offset} =
          Enum.reduce(maps, {st, types, next_id, [], 0}, fn m, {st, types, nid, acc, off} ->
            {st, types, nid, var_id, struct_sz} =
              btf_add_map_def(st, types, nid, m, base_types, id_arr_sz)

            entry = %{name: m.name, var_id: var_id, offset: off, size: struct_sz}
            {st, types, nid, [entry | acc], off + struct_sz}
          end)

        var_entries = Enum.reverse(var_entries)
        {st, maps_sec_off} = btf_str(st, ".maps")
        secinfos = Enum.map(var_entries, fn e -> {e.var_id, e.offset, e.size} end)
        {_id_maps_sec, types, next_id} = btf_add_datasec(types, next_id, maps_sec_off, offset, secinfos)
        {st, types, next_id, var_entries}
      end

    types_bin = types |> Enum.reverse() |> IO.iodata_to_binary()
    str_bin = st.bin

    header =
      <<@btf_magic::little-16, 1::8, 0::8, 24::little-32, 0::little-32,
        byte_size(types_bin)::little-32, byte_size(types_bin)::little-32,
        byte_size(str_bin)::little-32>>

    # Minimal .BTF.ext with a single valid func_info record at insn_off=0 -> id_func
    func_info_body =
      <<8::little-32, prog_sec_btf_off::little-32, 1::little-32, 0::little-32,
        id_func::little-32>>

    func_info_len = byte_size(func_info_body)

    btf_ext_bin =
      <<@btf_magic::little-16, 1::8, 0::8, 32::little-32, 0::little-32,
        func_info_len::little-32, func_info_len::little-32, 0::little-32,
        func_info_len::little-32, 0::little-32>> <> func_info_body

    {header <> types_bin <> str_bin, btf_ext_bin, map_layout}
  end

  defp btf_add_map_def(st, types, nid, m, base_types, id_arr_sz) do
    map_type_id =
      case m.type do
        n when is_integer(n) -> n
        a when is_atom(a) -> Map.fetch!(@map_types, a)
      end

    max_entries = Map.fetch!(m, :max_entries)

    # __uint(type, map_type_id)
    {id_type_arr, types, nid} = btf_add_array(types, nid, base_types.u32, id_arr_sz, map_type_id)
    {id_type_ptr, types, nid} = btf_add_ptr(types, nid, id_type_arr)

    # __uint(max_entries, max_entries)
    {id_max_arr, types, nid} = btf_add_array(types, nid, base_types.u32, id_arr_sz, max_entries)
    {id_max_ptr, types, nid} = btf_add_ptr(types, nid, id_max_arr)

    {st, type_field_off} = btf_str(st, "type")
    {st, max_field_off} = btf_str(st, "max_entries")

    {st, types, nid, members} =
      if map_type_id == @map_types.ringbuf do
        {st, types, nid, [{type_field_off, id_type_ptr, 0}, {max_field_off, id_max_ptr, 64}]}
      else
        key_btf_id = resolve_btf_scalar!(Map.get(m, :key_type, :u32), base_types)
        val_btf_id = resolve_btf_scalar!(Map.get(m, :value_type, :u64), base_types)
        {id_key_ptr, types, nid} = btf_add_ptr(types, nid, key_btf_id)
        {id_val_ptr, types, nid} = btf_add_ptr(types, nid, val_btf_id)
        {st, key_field_off} = btf_str(st, "key")
        {st, val_field_off} = btf_str(st, "value")

        {st, types, nid,
         [
           {type_field_off, id_type_ptr, 0},
           {max_field_off, id_max_ptr, 64},
           {key_field_off, id_key_ptr, 128},
           {val_field_off, id_val_ptr, 192}
         ]}
      end

    struct_sz = length(members) * 8
    {id_struct, types, nid} = btf_add_struct(types, nid, 0, struct_sz, members)
    {st, map_name_off} = btf_str(st, m.name)
    {id_var, types, nid} = btf_add_var(types, nid, map_name_off, id_struct, @btf_var_global_allocated)
    {st, types, nid, id_var, struct_sz}
  end

  defp resolve_btf_scalar!(kind, base_types) do
    Map.fetch!(base_types, kind)
  end

  defp btf_str(%{bin: bin, map: map} = st, str) do
    case Map.fetch(map, str) do
      {:ok, off} ->
        {st, off}

      :error ->
        off = byte_size(bin)
        {%{bin: bin <> str <> <<0>>, map: Map.put(map, str, off)}, off}
    end
  end

  defp btf_info(kind, vlen, kflag \\ 0) do
    (kflag <<< 31) ||| ((kind &&& 0x1F) <<< 24) ||| (vlen &&& 0xFFFF)
  end

  defp btf_add_int(types, nid, name_off, size, encoding, bits) do
    int_data = ((encoding &&& 0xF) <<< 24) ||| (bits &&& 0xFF)

    rec =
      <<name_off::little-32, btf_info(@btf_kind_int, 0)::little-32, size::little-32,
        int_data::little-32>>

    {nid, [rec | types], nid + 1}
  end

  defp btf_add_ptr(types, nid, target_id) do
    rec = <<0::little-32, btf_info(@btf_kind_ptr, 0)::little-32, target_id::little-32>>
    {nid, [rec | types], nid + 1}
  end

  defp btf_add_array(types, nid, elem_type, index_type, nelems) do
    rec =
      <<0::little-32, btf_info(@btf_kind_array, 0)::little-32, 0::little-32,
        elem_type::little-32, index_type::little-32, nelems::little-32>>

    {nid, [rec | types], nid + 1}
  end

  defp btf_add_struct(types, nid, name_off, size, members) do
    hdr = <<name_off::little-32, btf_info(@btf_kind_struct, length(members))::little-32, size::little-32>>

    body =
      Enum.map(members, fn {moff, mtype, bit_off} ->
        <<moff::little-32, mtype::little-32, bit_off::little-32>>
      end)

    {nid, [[hdr | body] | types], nid + 1}
  end

  defp btf_add_func_proto(types, nid, ret_type, params) do
    hdr = <<0::little-32, btf_info(@btf_kind_func_proto, length(params))::little-32, ret_type::little-32>>

    body =
      Enum.map(params, fn {poff, ptype} ->
        <<poff::little-32, ptype::little-32>>
      end)

    {nid, [[hdr | body] | types], nid + 1}
  end

  defp btf_add_func(types, nid, name_off, proto_id, linkage) do
    rec = <<name_off::little-32, btf_info(@btf_kind_func, linkage)::little-32, proto_id::little-32>>
    {nid, [rec | types], nid + 1}
  end

  defp btf_add_var(types, nid, name_off, type_id, linkage) do
    rec =
      <<name_off::little-32, btf_info(@btf_kind_var, 0)::little-32, type_id::little-32,
        linkage::little-32>>

    {nid, [rec | types], nid + 1}
  end

  defp btf_add_datasec(types, nid, name_off, size, secinfos) do
    hdr =
      <<name_off::little-32, btf_info(@btf_kind_datasec, length(secinfos))::little-32,
        size::little-32>>

    body =
      Enum.map(secinfos, fn {var_id, off, sz} ->
        <<var_id::little-32, off::little-32, sz::little-32>>
      end)

    {nid, [[hdr | body] | types], nid + 1}
  end

  # ==================== ELF64 Relocatable Builder ====================

  defp build_elf(prog_sec_name, prog_name, license, maps, code_bin, map_relocs) do
    license_bin = license <> <<0>>
    {btf_bin, btf_ext_bin, map_layout} = build_btf(prog_sec_name, prog_name, byte_size(license_bin), maps)
    has_maps = map_layout != []
    has_rel = map_relocs != []

    maps_bin =
      if has_maps do
        total = Enum.reduce(map_layout, 0, fn e, acc -> acc + e.size end)
        :binary.copy(<<0>>, total)
      else
        <<>>
      end

    # Fixed section index assignment:
    # 0: NULL
    # 1: <prog_sec_name>
    # 2: license
    # 3: .BTF
    # 4: .BTF.ext
    # optional: .maps, .rel<prog_sec_name>
    # followed by: .symtab, .strtab, .shstrtab
    prog_idx = 1
    lic_idx = 2
    _btf_idx = 3
    _btf_ext_idx = 4

    {maps_idx, idx} = if has_maps, do: {5, 6}, else: {nil, 5}
    {_rel_idx, idx} = if has_rel, do: {idx, idx + 1}, else: {nil, idx}

    symtab_idx = idx
    strtab_idx = idx + 1
    shstrtab_idx = idx + 2

    # Build .strtab + .symtab
    # Symbol 0: null
    # Symbol 1: prog_name (GLOBAL FUNC in prog_idx)
    # Symbol 2: _license (GLOBAL OBJECT in lic_idx)
    # Symbol 3..: maps (GLOBAL OBJECT in maps_idx)
    str = %{bin: <<0>>, map: %{"" => 0}}
    {str, prog_sym_off} = btf_str(str, prog_name)
    {str, lic_sym_off} = btf_str(str, "_license")

    {str, map_syms, map_sym_indices} =
      Enum.reduce(map_layout, {str, [], %{}, 3}, fn e, {st, syms, idx_map, sym_i} ->
        {st, off} = btf_str(st, e.name)
        sym = elf64_sym(off, sym_info(@stb_global, @stt_object), maps_idx, e.offset, e.size)
        {st, [sym | syms], Map.put(idx_map, e.name, sym_i), sym_i + 1}
      end)
      |> then(fn {st, syms, idx_map, _} -> {st, Enum.reverse(syms), idx_map} end)

    strtab_bin = str.bin

    symtab_bin =
      IO.iodata_to_binary([
        elf64_sym(0, 0, 0, 0, 0),
        elf64_sym(prog_sym_off, sym_info(@stb_global, @stt_func), prog_idx, 0, byte_size(code_bin)),
        elf64_sym(lic_sym_off, sym_info(@stb_global, @stt_object), lic_idx, 0, byte_size(license_bin))
        | map_syms
      ])

    rel_bin =
      if has_rel do
        Enum.map(map_relocs, fn %{offset: off, map_name: mname} ->
          sym_i = Map.fetch!(map_sym_indices, mname)
          r_info = (sym_i <<< 32) ||| @r_bpf_64_64
          <<off::little-64, r_info::little-64>>
        end)
        |> IO.iodata_to_binary()
      else
        <<>>
      end

    # Section descriptors (excluding null section 0)
    sec_specs =
      [
        %{
          name: prog_sec_name,
          type: @sht_progbits,
          flags: @shf_alloc ||| @shf_execinstr,
          link: 0,
          info: 0,
          align: 8,
          entsize: 0,
          data: code_bin
        },
        %{
          name: "license",
          type: @sht_progbits,
          flags: @shf_alloc ||| @shf_write,
          link: 0,
          info: 0,
          align: 1,
          entsize: 0,
          data: license_bin
        },
        %{
          name: ".BTF",
          type: @sht_progbits,
          flags: 0,
          link: 0,
          info: 0,
          align: 4,
          entsize: 0,
          data: btf_bin
        },
        %{
          name: ".BTF.ext",
          type: @sht_progbits,
          flags: 0,
          link: 0,
          info: 0,
          align: 4,
          entsize: 0,
          data: btf_ext_bin
        }
      ] ++
        if(has_maps,
          do: [
            %{
              name: ".maps",
              type: @sht_progbits,
              flags: @shf_alloc ||| @shf_write,
              link: 0,
              info: 0,
              align: 8,
              entsize: 0,
              data: maps_bin
            }
          ],
          else: []
        ) ++
        if(has_rel,
          do: [
            %{
              name: ".rel" <> prog_sec_name,
              type: @sht_rel,
              flags: @shf_info_link,
              link: symtab_idx,
              info: prog_idx,
              align: 8,
              entsize: 16,
              data: rel_bin
            }
          ],
          else: []
        ) ++
        [
          %{
            name: ".symtab",
            type: @sht_symtab,
            flags: 0,
            link: strtab_idx,
            info: 1,
            align: 8,
            entsize: 24,
            data: symtab_bin
          },
          %{
            name: ".strtab",
            type: @sht_strtab,
            flags: 0,
            link: 0,
            info: 0,
            align: 1,
            entsize: 0,
            data: strtab_bin
          },
          %{
            name: ".shstrtab",
            type: @sht_strtab,
            flags: 0,
            link: 0,
            info: 0,
            align: 1,
            entsize: 0,
            data: <<>>
          }
        ]

    # Build .shstrtab
    {shstr, name_offs} =
      Enum.reduce(sec_specs, {%{bin: <<0>>, map: %{"" => 0}}, []}, fn s, {st, offs} ->
        {st, off} = btf_str(st, s.name)
        {st, [off | offs]}
      end)

    shstrtab_bin = shstr.bin
    name_offs = Enum.reverse(name_offs)

    sec_specs =
      List.update_at(sec_specs, -1, fn s -> %{s | data: shstrtab_bin} end)

    # Lay out section data starting right after 64-byte ELF header
    {data_chunks, shdrs, end_off} =
      Enum.zip(sec_specs, name_offs)
      |> Enum.reduce({[], [elf64_shdr_null()], 64}, fn {s, name_off}, {chunks, hdrs, off} ->
        aligned_off = align_up(off, max(s.align, 1))
        pad = :binary.copy(<<0>>, aligned_off - off)
        sz = byte_size(s.data)

        shdr =
          elf64_shdr(name_off, s.type, s.flags, aligned_off, sz, s.link, s.info, s.align, s.entsize)

        {[s.data, pad | chunks], [shdr | hdrs], aligned_off + sz}
      end)

    shoff = align_up(end_off, 8)
    shoff_pad = :binary.copy(<<0>>, shoff - end_off)
    shnum = length(sec_specs) + 1

    ehdr =
      <<0x7F, "ELF", 2::8, 1::8, 1::8, 0::8, 0::64, @et_rel::little-16, @em_bpf::little-16,
        1::little-32, 0::little-64, 0::little-64, shoff::little-64, 0::little-32, 64::little-16,
        0::little-16, 0::little-16, 64::little-16, shnum::little-16, shstrtab_idx::little-16>>

    IO.iodata_to_binary([
      ehdr,
      Enum.reverse(data_chunks),
      shoff_pad,
      Enum.reverse(shdrs)
    ])
  end

  defp sym_info(bind, type), do: ((bind &&& 0xF) <<< 4) ||| (type &&& 0xF)

  defp elf64_sym(name_off, info, shndx, value, size) do
    <<name_off::little-32, info::8, 0::8, shndx::little-16, value::little-64, size::little-64>>
  end

  defp elf64_shdr_null do
    :binary.copy(<<0>>, 64)
  end

  defp elf64_shdr(name, type, flags, offset, size, link, info, addralign, entsize) do
    <<name::little-32, type::little-32, flags::little-64, 0::little-64, offset::little-64,
      size::little-64, link::little-32, info::little-32, addralign::little-64,
      entsize::little-64>>
  end

  defp align_up(val, align) when align <= 1, do: val

  defp align_up(val, align) do
    rem_v = rem(val, align)
    if rem_v == 0, do: val, else: val + (align - rem_v)
  end
end
