defmodule Refract.Diagnostics do
  @moduledoc """
  Source-mapped Linux eBPF verifier error diagnostics.

  Parses instruction indices (`N: (op) ...`, `insn N`, `insn #N`, `from A to B`)
  from Linux kernel verifier logs and annotates them with the originating
  Elixir `Refract.Plug` module, `file:line`, and operation description recorded
  by `Refract.Compiler.Pure.compile_ir/2`.
  """

  @line_insn_re ~r/^\s*(\d+):\s*\([0-9a-fA-F]{2}\)/
  @named_insn_re ~r/\binsn\s+#?(\d+)\b/i
  @from_to_re ~r/\bfrom\s+(\d+)\s+to\s+(\d+)\b/i

  @doc """
  Extracts all instruction offsets mentioned in a kernel verifier log string,
  in order of appearance.
  """
  def parse_verifier_insns(verifier_log) when is_binary(verifier_log) do
    verifier_log
    |> String.split(~r/\r?\n/)
    |> Enum.flat_map(&extract_line_insns/1)
  end

  @doc """
  Looks up an instruction offset in a single-program or multi-program
  `source_map` (or a `use Refract` module atom).

  Returns `{:ok, %{program: prog_name, insn: idx, plug: mod, file: file, line: line, desc: desc}}`
  or `:error`.
  """
  def locate_insn(source_map_or_mod, insn_idx, opts \\ []) when is_integer(insn_idx) do
    {prog_name, flat_map} = resolve_source_map(source_map_or_mod, opts)

    case lookup_exact_or_prior(flat_map, insn_idx) do
      {:ok, entry} ->
        {:ok, Map.merge(entry, %{program: prog_name, insn: insn_idx})}

      :error ->
        :error
    end
  end

  @doc """
  Formats a Linux kernel eBPF verifier log by mapping instruction offsets back
  to their originating Elixir `Refract.Plug` module, source file, and line.

  `source_map` may be:
    * A single program map `%{insn_idx => %{plug: ..., file: ..., line: ..., desc: ...}}`
    * A multi-program map `%{prog_c_name => %{insn_idx => ...}}` (pass
      `program: name` to select a specific program)
    * A `use Refract` module atom
  """
  def format_verifier_error(verifier_log, source_map, opts \\ [])
      when is_binary(verifier_log) and is_list(opts) do
    {prog_name, flat_map} = resolve_source_map(source_map, opts)
    lines = String.split(verifier_log, ~r/\r?\n/)

    {annotated_lines, last_seen_insn, cited_insn} =
      Enum.reduce(lines, {[], nil, nil}, fn line, {acc, last_i, cited_i} ->
        line_insns = extract_line_insns(line)
        explicit_cited = extract_explicit_insn(line)

        annotation =
          case line_insns do
            [idx | _] ->
              case lookup_exact_or_prior(flat_map, idx) do
                {:ok, entry} -> "  <-- " <> format_tag(entry)
                :error -> ""
              end

            [] ->
              ""
          end

        new_last =
          case line_insns do
            [] -> last_i
            list -> List.last(list)
          end

        new_cited = explicit_cited || cited_i
        {[line <> annotation | acc], new_last, new_cited}
      end)

    offending_idx = cited_insn || last_seen_insn
    annotated = annotated_lines |> Enum.reverse() |> Enum.join("\n")

    header = build_summary_header(prog_name, offending_idx, flat_map)
    header <> "\n\nAnnotated verifier log:\n" <> annotated
  end

  # ==================== Helpers ====================

  defp resolve_source_map(mod, opts) when is_atom(mod) do
    Code.ensure_loaded!(mod)

    if function_exported?(mod, :__refract__, 1) do
      resolve_source_map(mod.__refract__(:source_map), opts)
    else
      {nil, %{}}
    end
  end

  defp resolve_source_map(%{source_map: sm}, opts) when is_map(sm) do
    resolve_source_map(sm, opts)
  end

  defp resolve_source_map(sm, opts) when is_map(sm) do
    cond do
      map_size(sm) == 0 ->
        {Keyword.get(opts, :program), %{}}

      is_integer(sm |> Map.keys() |> hd()) ->
        {Keyword.get(opts, :program), sm}

      true ->
        case Keyword.get(opts, :program) do
          nil ->
            {prog, m} = sm |> Enum.sort_by(fn {k, _} -> to_string(k) end) |> hd()
            {prog, m}

          requested ->
            req_str = to_string(requested)

            case Enum.find(sm, fn {k, _} -> k == requested or to_string(k) == req_str end) do
              {prog, m} -> {prog, m}
              nil -> {requested, %{}}
            end
        end
    end
  end

  defp lookup_exact_or_prior(flat_map, _idx) when map_size(flat_map) == 0, do: :error

  defp lookup_exact_or_prior(flat_map, idx) do
    case Map.fetch(flat_map, idx) do
      {:ok, entry} ->
        {:ok, entry}

      :error ->
        # Handle second slot of a 16-byte LD_IMM64 instruction (pc - 1)
        case Map.fetch(flat_map, idx - 1) do
          {:ok, entry} -> {:ok, entry}
          :error -> :error
        end
    end
  end

  defp extract_line_insns(line) do
    prefix =
      case Regex.run(@line_insn_re, line) do
        [_, num] -> [String.to_integer(num)]
        _ -> []
      end

    named =
      Regex.scan(@named_insn_re, line)
      |> Enum.map(fn [_, num] -> String.to_integer(num) end)

    jumps =
      Regex.scan(@from_to_re, line)
      |> Enum.flat_map(fn [_, a, b] -> [String.to_integer(a), String.to_integer(b)] end)

    Enum.uniq(prefix ++ named ++ jumps)
  end

  defp extract_explicit_insn(line) do
    case Regex.run(@named_insn_re, line) do
      [_, num] -> String.to_integer(num)
      _ -> nil
    end
  end

  defp build_summary_header(prog_name, nil, _flat_map) do
    prog_line = if prog_name, do: "\n  Program: #{prog_name}", else: ""
    "eBPF Verifier Error (no instruction offset found in log):#{prog_line}"
  end

  defp build_summary_header(prog_name, idx, flat_map) do
    prog_line = if prog_name, do: "\n  Program: #{prog_name}", else: ""

    case lookup_exact_or_prior(flat_map, idx) do
      {:ok, entry} ->
        plug_str = if entry[:plug], do: inspect(entry[:plug]), else: "(prologue/epilogue)"
        src_str = format_source_loc(entry[:file], entry[:line])
        desc_str = entry[:desc] || to_string(entry[:op])

        """
        eBPF Verifier Error mapped to Elixir source:#{prog_line}
          Offending insn: ##{idx}
          Plug: #{plug_str}
          Source: #{src_str}
          Operation: #{desc_str}
        """
        |> String.trim_trailing()

      :error ->
        "eBPF Verifier Error:#{prog_line}\n  Offending insn: ##{idx} (unmapped)"
    end
  end

  defp format_tag(entry) do
    plug_str = if entry[:plug], do: inspect(entry[:plug]), else: "prologue"
    loc = format_source_loc(entry[:file], entry[:line])
    desc = entry[:desc]

    parts =
      ["[#{plug_str} (#{loc})"]
      |> then(fn list -> if desc, do: list ++ [" - #{desc}]"], else: list ++ ["]"] end)

    Enum.join(parts, "")
  end

  defp format_source_loc(file, line) when is_binary(file) and is_integer(line) do
    "#{file}:#{line}"
  end

  defp format_source_loc(file, _line) when is_binary(file), do: file
  defp format_source_loc(_file, line) when is_integer(line), do: "line #{line}"
  defp format_source_loc(_, _), do: "unknown"
end
