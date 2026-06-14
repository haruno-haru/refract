defmodule Refract.Disasm do
  @moduledoc """
  Pure-Elixir eBPF ISA v3 disassembler for raw instruction binaries, compiled
  ELF64 (`EM_BPF`) objects, and `use Refract` modules.

  Decodes 8-byte eBPF instructions and 16-byte `LD_IMM64` pairs into clean,
  readable disassembly output for `IEx` and test diagnostics.
  """

  import Bitwise

  @helper_names %{
    1 => "bpf_map_lookup_elem",
    2 => "bpf_map_update_elem",
    3 => "bpf_map_delete_elem",
    5 => "bpf_ktime_get_ns",
    14 => "bpf_get_current_pid_tgid",
    26 => "bpf_skb_load_bytes",
    131 => "bpf_ringbuf_reserve",
    132 => "bpf_ringbuf_submit",
    133 => "bpf_ringbuf_discard"
  }

  @alu_ops %{
    0x00 => "+=",
    0x10 => "-=",
    0x20 => "*=",
    0x30 => "/=",
    0x40 => "|=",
    0x50 => "&=",
    0x60 => "<<=",
    0x70 => ">>=",
    0x90 => "%=",
    0xA0 => "^=",
    0xB0 => "=",
    0xC0 => "s>>="
  }

  @jmp_ops %{
    0x10 => "==",
    0x20 => ">",
    0x30 => ">=",
    0x40 => "&",
    0x50 => "!=",
    0x60 => "s>",
    0x70 => "s>=",
    0xA0 => "<",
    0xB0 => "<=",
    0xC0 => "s<",
    0xD0 => "s<="
  }

  @mem_sizes %{
    0x00 => "u32",
    0x08 => "u16",
    0x10 => "u8",
    0x18 => "u64"
  }

  @doc """
  Disassembles a raw eBPF instruction binary, an ELF64 (`EM_BPF`) object binary,
  a compilation result map containing `:elf`, or a `use Refract` module atom into
  a formatted disassembly string.

  Options:
    * `:program` - filter ELF disassembly to a specific program name (string or atom)
    * `:source_map` - optional instruction source map for inline comments
  """
  def disasm(input, opts \\ [])

  def disasm(mod, opts) when is_atom(mod) and is_list(opts) do
    Code.ensure_loaded!(mod)

    if function_exported?(mod, :__refract__, 1) do
      elf = mod.__refract__(:elf)
      sm = Keyword.get_lazy(opts, :source_map, fn -> mod.__refract__(:source_map) end)
      disasm(elf, Keyword.put(opts, :source_map, sm))
    else
      raise ArgumentError, "module #{inspect(mod)} does not use Refract"
    end
  end

  def disasm(%{elf: elf} = compiled, opts) when is_binary(elf) and is_list(opts) do
    sm = Keyword.get(opts, :source_map, Map.get(compiled, :source_map))
    disasm(elf, Keyword.put(opts, :source_map, sm))
  end

  def disasm(<<0x7F, "ELF", _::binary>> = elf, opts) when is_list(opts) do
    case extract_elf_programs(elf) do
      {:ok, programs} ->
        filter =
          case Keyword.get(opts, :program) do
            nil -> nil
            p -> to_string(p)
          end

        selected =
          case filter do
            nil -> programs
            name -> Enum.filter(programs, fn p -> p.name == name end)
          end

        sm_root = Keyword.get(opts, :source_map) || %{}

        selected
        |> Enum.map(fn prog ->
          prog_sm = Map.get(sm_root, prog.name, %{})
          {:ok, insns} = decode(prog.code)
          header = "<#{prog.name}> (section #{prog.section}, #{div(byte_size(prog.code), 8)} insns):"
          body = format_decoded(insns, prog_sm)
          header <> "\n" <> body
        end)
        |> Enum.join("\n\n")

      {:error, reason} ->
        raise ArgumentError, "failed to disassemble ELF: #{inspect(reason)}"
    end
  end

  def disasm(code_bin, opts) when is_binary(code_bin) and is_list(opts) do
    case decode(code_bin) do
      {:ok, insns} ->
        sm = Keyword.get(opts, :source_map) || %{}
        format_decoded(insns, sm)

      {:error, reason} ->
        raise ArgumentError, "failed to disassemble bytecode: #{inspect(reason)}"
    end
  end

  @doc """
  Decodes a raw little-endian eBPF instruction binary into a list of
  instruction maps `%{pc: int, opcode: byte, bytes: binary, text: string}`.
  """
  def decode(code_bin) when is_binary(code_bin) do
    if rem(byte_size(code_bin), 8) != 0 do
      {:error, {:unaligned_bytecode, byte_size(code_bin)}}
    else
      decode_loop(code_bin, 0, [])
    end
  end

  @doc """
  Extracts executable program symbol slices from an ELF64 (`EM_BPF`) binary.
  """
  def extract_elf_programs(
        <<0x7F, "ELF", 2::8, 1::8, _ver::8, _abi::8, _pad::64, _type::little-16,
          247::little-16, _e_ver::little-32, _entry::little-64, _phoff::little-64,
          shoff::little-64, _flags::little-32, _ehsize::little-16, _phent::little-16,
          _phnum::little-16, shentsize::little-16, shnum::little-16, shstrndx::little-16,
          _rest::binary>> = elf
      ) do
    shdrs =
      for i <- 0..(shnum - 1) do
        off = shoff + i * shentsize

        <<name_off::little-32, sh_type::little-32, sh_flags::little-64, _addr::little-64,
          sh_offset::little-64, sh_size::little-64, sh_link::little-32, sh_info::little-32,
          _align::little-64, sh_entsize::little-64>> = binary_part(elf, off, 64)

        %{
          idx: i,
          name_off: name_off,
          type: sh_type,
          flags: sh_flags,
          offset: sh_offset,
          size: sh_size,
          link: sh_link,
          info: sh_info,
          entsize: sh_entsize
        }
      end

    shstr_hdr = Enum.at(shdrs, shstrndx)
    shstr_bin = binary_part(elf, shstr_hdr.offset, shstr_hdr.size)

    shdrs =
      Enum.map(shdrs, fn s ->
        Map.put(s, :name, read_cstr(shstr_bin, s.name_off))
      end)

    shdr_by_idx = Map.new(shdrs, &{&1.idx, &1})

    symtab = Enum.find(shdrs, &(&1.type == 2))

    programs =
      if symtab != nil and symtab.entsize >= 24 do
        strtab = Map.fetch!(shdr_by_idx, symtab.link)
        strtab_bin = binary_part(elf, strtab.offset, strtab.size)
        sym_count = div(symtab.size, symtab.entsize)

        for i <- 0..(sym_count - 1),
            sym_off = symtab.offset + i * symtab.entsize,
            <<st_name::little-32, st_info::8, _other::8, st_shndx::little-16,
              st_value::little-64, st_size::little-64>> = binary_part(elf, sym_off, 24),
            (st_info &&& 0xF) == 2 and st_size > 0 do
          sec = Map.fetch!(shdr_by_idx, st_shndx)
          code = binary_part(elf, sec.offset + st_value, st_size)

          %{
            name: read_cstr(strtab_bin, st_name),
            section: sec.name,
            offset: st_value,
            size: st_size,
            code: code
          }
        end
      else
        for s <- shdrs, (s.flags &&& 0x4) == 0x4 and s.size > 0 do
          %{
            name: s.name,
            section: s.name,
            offset: 0,
            size: s.size,
            code: binary_part(elf, s.offset, s.size)
          }
        end
      end

    {:ok, programs}
  end

  def extract_elf_programs(_), do: {:error, :invalid_elf64_bpf}

  # ==================== Decoder ====================

  defp decode_loop(<<>>, _pc, acc), do: {:ok, Enum.reverse(acc)}

  defp decode_loop(
         <<0x18::8, regs::8, 0::little-16, lo::little-unsigned-32, 0::8, 0::8, 0::little-16,
           hi::little-unsigned-32, rest::binary>>,
         pc,
         acc
       ) do
    dst = regs &&& 0xF
    src = (regs >>> 4) &&& 0xF
    imm64 = (hi <<< 32) ||| lo

    text =
      case src do
        0 when imm64 == 0 ->
          "r#{dst} = 0x0 ll"

        1 ->
          "r#{dst} = map_fd(0x#{Integer.to_string(imm64, 16)}) ll"

        _ ->
          "r#{dst} = 0x#{Integer.to_string(imm64, 16)} ll"
      end

    bytes =
      <<0x18::8, regs::8, 0::little-16, lo::little-unsigned-32, 0::8, 0::8, 0::little-16,
        hi::little-unsigned-32>>

    entry = %{pc: pc, opcode: 0x18, bytes: bytes, text: text}
    decode_loop(rest, pc + 2, [entry | acc])
  end

  defp decode_loop(<<0x18::8, _::binary>>, pc, _acc) do
    {:error, {:truncated_ld_imm64, pc}}
  end

  defp decode_loop(
         <<op::8, regs::8, off::little-signed-16, imm::little-signed-32, rest::binary>>,
         pc,
         acc
       ) do
    dst = regs &&& 0xF
    src = (regs >>> 4) &&& 0xF
    bytes = <<op::8, regs::8, off::little-signed-16, imm::little-signed-32>>
    text = decode_insn_text(op, dst, src, off, imm, pc)
    entry = %{pc: pc, opcode: op, bytes: bytes, text: text}
    decode_loop(rest, pc + 1, [entry | acc])
  end

  defp decode_insn_text(0x95, _dst, _src, _off, _imm, _pc), do: "exit"

  defp decode_insn_text(0x85, _dst, _src, _off, imm, _pc) do
    case Map.fetch(@helper_names, imm) do
      {:ok, name} -> "call #{name} (##{imm})"
      :error -> "call ##{imm}"
    end
  end

  defp decode_insn_text(0x05, _dst, _src, off, _imm, pc) do
    "goto #{format_signed_off(off)} (pc=#{pc + 1 + off})"
  end

  defp decode_insn_text(0xDB, dst, src, off, _imm, _pc) do
    "lock *(u64 *)(r#{dst} #{format_mem_off(off)}) += r#{src}"
  end

  defp decode_insn_text(0xC3, dst, src, off, _imm, _pc) do
    "lock *(u32 *)(r#{dst} #{format_mem_off(off)}) += w#{src}"
  end

  defp decode_insn_text(op, dst, src, off, imm, pc) do
    cls = op &&& 0x07

    case cls do
      0x07 ->
        decode_alu("r", op, dst, src, imm)

      0x04 ->
        decode_alu("w", op, dst, src, imm)

      0x01 ->
        sz = Map.get(@mem_sizes, op &&& 0x18, "u?")
        "r#{dst} = *(#{sz} *)(r#{src} #{format_mem_off(off)})"

      0x03 ->
        sz = Map.get(@mem_sizes, op &&& 0x18, "u?")
        "*(#{sz} *)(r#{dst} #{format_mem_off(off)}) = r#{src}"

      0x02 ->
        sz = Map.get(@mem_sizes, op &&& 0x18, "u?")
        "*(#{sz} *)(r#{dst} #{format_mem_off(off)}) = #{imm}"

      0x05 ->
        decode_jmp("r", op, dst, src, off, imm, pc)

      0x06 ->
        decode_jmp("w", op, dst, src, off, imm, pc)

      _ ->
        ".insn 0x#{hex2(op)} dst=r#{dst} src=r#{src} off=#{off} imm=#{imm}"
    end
  end

  defp decode_alu(prefix, op, dst, src, imm) do
    code = op &&& 0xF0
    src_flag = op &&& 0x08

    case {code, src_flag} do
      {0x80, _} ->
        "#{prefix}#{dst} = -#{prefix}#{dst}"

      {c, 0x08} ->
        sym = Map.get(@alu_ops, c, "op?")
        "#{prefix}#{dst} #{sym} #{prefix}#{src}"

      {c, 0x00} ->
        sym = Map.get(@alu_ops, c, "op?")
        "#{prefix}#{dst} #{sym} #{imm}"
    end
  end

  defp decode_jmp(prefix, op, dst, src, off, imm, pc) do
    code = op &&& 0xF0
    src_flag = op &&& 0x08
    cmp = Map.get(@jmp_ops, code, "cmp?")
    rhs = if src_flag == 0x08, do: "#{prefix}#{src}", else: "#{imm}"
    "if #{prefix}#{dst} #{cmp} #{rhs} goto #{format_signed_off(off)} (pc=#{pc + 1 + off})"
  end

  defp format_decoded(insns, sm) do
    Enum.map_join(insns, "\n", fn %{pc: pc, text: text} ->
      pc_str = String.pad_leading(Integer.to_string(pc), 4)
      comment = format_src_comment(Map.get(sm, pc))
      "#{pc_str}: #{text}#{comment}"
    end)
  end

  defp format_src_comment(nil), do: ""

  defp format_src_comment(%{plug: plug, file: file, line: line, desc: desc}) do
    parts =
      []
      |> maybe_add(plug, fn p -> inspect(p) end)
      |> maybe_add(file && line, fn _ -> "#{Path.basename(file)}:#{line}" end)
      |> maybe_add(desc, fn d -> d end)

    case parts do
      [] -> ""
      list -> "  ; " <> Enum.join(list, " | ")
    end
  end

  defp format_src_comment(_), do: ""

  defp maybe_add(acc, nil, _fun), do: acc
  defp maybe_add(acc, false, _fun), do: acc
  defp maybe_add(acc, val, fun), do: acc ++ [fun.(val)]

  defp format_mem_off(off) when off >= 0, do: "+ #{off}"
  defp format_mem_off(off), do: "- #{abs(off)}"

  defp format_signed_off(off) when off >= 0, do: "+#{off}"
  defp format_signed_off(off), do: "#{off}"

  defp hex2(byte) do
    byte |> Integer.to_string(16) |> String.pad_leading(2, "0")
  end

  defp read_cstr(bin, off) do
    size = byte_size(bin)

    if off >= size do
      ""
    else
      rest = binary_part(bin, off, size - off)

      case :binary.match(rest, <<0>>) do
        {len, 1} -> binary_part(rest, 0, len)
        :nomatch -> rest
      end
    end
  end
end
