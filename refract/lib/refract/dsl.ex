defmodule Refract.DSL do
  @moduledoc """
  Unified compile-time DSL backing `use Refract`.

  One Elixir module compiles to one multi-program, multi-map little-endian
  `bpfel` ELF64 object embedded directly into the `.beam` at `mix compile` time
  (on both macOS and Linux with zero `clang` dependency).

  Example:

      defmodule MyEdge.Gateway do
        use Refract

        counter   :blocked_dns
        blocklist :bad_ips, type: :lpm_ipv4, max_entries: 10_000
        stream    :alerts,  ringbuf_kb: 256

        xdp :ingress do
          plug Refract.Plugs.DropInvalid
          drop ipv4(src_in: :bad_ips), count: :blocked_dns
          drop udp(dport: 53),         count: :blocked_dns, emit: :alerts
          pass tcp(dport: 443)
          default :pass
        end

        tcx :egress, direction: :egress do
          drop tcp(dport: 25)
          default :pass
        end
      end
  """

  alias Refract.Compiler.Pure
  alias Refract.IR
  alias Refract.IR.MapDef
  alias Refract.IR.Program
  alias Refract.Plug, as: BpfPlug

  defmacro __using__(opts \\ []) do
    license = Keyword.get(opts, :license, "GPL")

    quote do
      import Refract.DSL,
        only: [
          counter: 1,
          counter: 2,
          blocklist: 1,
          blocklist: 2,
          stream: 1,
          stream: 2,
          bpf_map: 2,
          xdp: 2,
          xdp: 3,
          tcx: 2,
          tcx: 3,
          trace: 3,
          plug: 1,
          plug: 2,
          drop: 1,
          drop: 2,
          pass: 1,
          pass: 2,
          default: 1
        ]

      Module.register_attribute(__MODULE__, :__refract_maps__, accumulate: true)
      Module.register_attribute(__MODULE__, :__refract_programs__, accumulate: true)
      Module.register_attribute(__MODULE__, :__refract_plug_maps__, accumulate: true)
      Module.put_attribute(__MODULE__, :__refract_license__, unquote(license))
      Module.put_attribute(__MODULE__, :__refract_in_hook__, false)
      Module.put_attribute(__MODULE__, :__refract_hook_ops__, [])
      Module.put_attribute(__MODULE__, :__refract_hook_default__, :pass)

      @before_compile Refract.DSL
    end
  end

  # ==================== Module-Level Map Declarations ====================

  @doc """
  Declares a module-level counter map (`:percpu_array` by default, `key: u32`,
  `value: u64`).
  """
  defmacro counter(id, opts \\ []) do
    quote do
      @__refract_maps__ Refract.IR.counter_map(unquote(id), unquote(opts))
    end
  end

  @doc """
  Declares a module-level IPv4 blocklist map (`type: :lpm_ipv4 | :lru_hash | :hash`).
  """
  defmacro blocklist(id, opts \\ []) do
    quote do
      @__refract_maps__ Refract.IR.blocklist_map(unquote(id), unquote(opts))
    end
  end

  @doc """
  Declares a module-level RingBuf event stream (`ringbuf_kb:` default `256`).
  IR normalization automatically registers `"__refract_rb_drops_<name>"`.
  """
  defmacro stream(id, opts \\ []) do
    quote do
      @__refract_maps__ Refract.IR.stream_map(unquote(id), unquote(opts))
    end
  end

  @doc """
  Declares a custom BPF map using explicit `%Refract.IR.MapDef{}` fields.
  """
  defmacro bpf_map(id, opts) do
    quote do
      @__refract_maps__ struct!(
                         Refract.IR.MapDef,
                         Keyword.merge([id: unquote(id), name: Atom.to_string(unquote(id))], unquote(opts))
                       )
    end
  end

  # ==================== Hook Blocks ====================

  @doc """
  Declares an `xdp` program hook block sharing all module-level maps.
  """
  defmacro xdp(name, do: block) do
    build_hook_block(name, :xdp, [], block)
  end

  defmacro xdp(name, opts, do: block) do
    build_hook_block(name, :xdp, opts, block)
  end

  @doc """
  Declares a `tcx` program hook block (`direction: :ingress | :egress`).
  """
  defmacro tcx(name, do: block) do
    dir = if name == :egress, do: :egress, else: :ingress
    build_hook_block(name, {:tcx, dir}, [], block)
  end

  defmacro tcx(name, opts, do: block) do
    dir =
      case opts do
        kw when is_list(kw) ->
          Keyword.get(kw, :direction, if(name == :egress, do: :egress, else: :ingress))

        _ ->
          if name == :egress, do: :egress, else: :ingress
      end

    build_hook_block(name, {:tcx, dir}, opts, block)
  end

  @doc """
  Declares a kernel `tracepoint` hook block.

  Target may be a `"category/name"` string or keyword options
  `[tracepoint: "category/name"]` / `[category: "syscalls", name: "sys_enter_openat"]`.
  """
  defmacro trace(name, target_or_opts, do: block) do
    {target, opts} =
      cond do
        is_binary(target_or_opts) ->
          {target_or_opts, []}

        is_list(target_or_opts) ->
          tp =
            Keyword.get(target_or_opts, :tracepoint) ||
              "#{Keyword.fetch!(target_or_opts, :category)}/#{Keyword.fetch!(target_or_opts, :name)}"

          {tp, target_or_opts}

        true ->
          raise ArgumentError, "trace/3 expects a \"category/name\" string or keyword options"
      end

    build_hook_block(name, {:tracepoint, target}, opts, block)
  end

  defp build_hook_block(name, hook, opts, block) do
    quote do
      if Module.get_attribute(__MODULE__, :__refract_in_hook__) do
        raise CompileError, description: "nested Refract hook blocks are not allowed"
      end

      Module.put_attribute(__MODULE__, :__refract_in_hook__, true)
      Module.put_attribute(__MODULE__, :__refract_hook_ops__, [])
      Module.put_attribute(__MODULE__, :__refract_hook_default__, :pass)

      unquote(block)

      __ops__ = Module.get_attribute(__MODULE__, :__refract_hook_ops__) |> Enum.reverse()
      __default__ = Module.get_attribute(__MODULE__, :__refract_hook_default__)
      __opts__ = unquote(opts)
      __hook__ = unquote(Macro.escape(hook))
      __name__ = unquote(name)

      @__refract_programs__ %Refract.IR.Program{
        name: __name__,
        c_name: Keyword.get(__opts__, :prog_name, Refract.IR.default_c_name(__hook__, __name__)),
        hook: __hook__,
        section: Keyword.get(__opts__, :section, Refract.IR.section_for_hook(__hook__)),
        ops: __ops__,
        default_action: __default__
      }

      Module.put_attribute(__MODULE__, :__refract_in_hook__, false)
      Module.put_attribute(__MODULE__, :__refract_hook_ops__, [])
    end
  end

  # ==================== Pipeline Statements Inside Hook Blocks ====================

  @doc """
  Appends a `Refract.Plug` module to the current hook pipeline.
  """
  defmacro plug(plug_mod, opts \\ []) do
    file = __CALLER__.file
    line = __CALLER__.line

    quote do
      Refract.DSL.__add_plug__(__MODULE__, unquote(plug_mod), unquote(opts), unquote(file), unquote(line))
    end
  end

  @doc """
  Declarative drop rule sugar inside a hook block:
    * `drop :invalid` -> `Refract.Plugs.DropInvalid`
    * `drop udp(dport: 53), count: :c, emit: :s` -> `Refract.Plugs.DropUDP`
    * `drop tcp(dport: 25), count: :c, emit: :s` -> `Refract.Plugs.DropTCP`
    * `drop ipv4(src_in: :bad_ips), count: :c, emit: :s` -> `Refract.Plugs.Blocklist`
  """
  defmacro drop(matcher, opts \\ []) do
    file = __CALLER__.file
    line = __CALLER__.line
    {plug_mod, merged_opts_ast} = desugar_rule(:drop, matcher, opts)

    quote do
      Refract.DSL.__add_plug__(
        __MODULE__,
        unquote(plug_mod),
        unquote(merged_opts_ast),
        unquote(file),
        unquote(line)
      )
    end
  end

  @doc """
  Declarative pass rule sugar inside a hook block:
    * `pass udp(dport: 443), count: :c, emit: :s` -> `Refract.Plugs.PassUDP`
    * `pass tcp(dport: 443), count: :c, emit: :s` -> `Refract.Plugs.PassTCP`
    * `pass ipv4(src_in: :allowlist), count: :c, emit: :s` -> `Refract.Plugs.Blocklist` (`action: :pass`)
  """
  defmacro pass(matcher, opts \\ []) do
    file = __CALLER__.file
    line = __CALLER__.line
    {plug_mod, merged_opts_ast} = desugar_rule(:pass, matcher, opts)

    quote do
      Refract.DSL.__add_plug__(
        __MODULE__,
        unquote(plug_mod),
        unquote(merged_opts_ast),
        unquote(file),
        unquote(line)
      )
    end
  end

  @doc """
  Sets the default fallback action (`:pass`, `:drop`, `:tx`, `:next`, etc.) for
  packets that reach the end of the current hook pipeline.
  """
  defmacro default(action) do
    quote do
      if not Module.get_attribute(__MODULE__, :__refract_in_hook__) do
        raise CompileError, description: "default/1 must be called inside an xdp/tcx/trace block"
      end

      Module.put_attribute(__MODULE__, :__refract_hook_default__, unquote(action))
    end
  end

  # ==================== Compile-Time Support ====================

  @doc false
  def __add_plug__(mod, plug_mod, opts, file, line) do
    if not Module.get_attribute(mod, :__refract_in_hook__) do
      raise CompileError,
        file: file,
        line: line,
        description: "plug/drop/pass must be called inside an xdp, tcx, or trace hook block"
    end

    {plug_maps, ops} = BpfPlug.expand(plug_mod, opts, file: file, line: line)

    Enum.each(plug_maps, fn m ->
      Module.put_attribute(mod, :__refract_plug_maps__, m)
    end)

    existing = Module.get_attribute(mod, :__refract_hook_ops__) || []
    Module.put_attribute(mod, :__refract_hook_ops__, Enum.reverse(ops) ++ existing)
  end

  defp desugar_rule(:drop, :invalid, opts) do
    {Refract.Plugs.DropInvalid, opts}
  end

  defp desugar_rule(:drop, {:udp, _meta, [match_opts]}, opts) do
    {Refract.Plugs.DropUDP, quote(do: Keyword.merge(unquote(match_opts), unquote(opts)))}
  end

  defp desugar_rule(:drop, {:tcp, _meta, [match_opts]}, opts) do
    {Refract.Plugs.DropTCP, quote(do: Keyword.merge(unquote(match_opts), unquote(opts)))}
  end

  defp desugar_rule(:pass, {:udp, _meta, [match_opts]}, opts) do
    {Refract.Plugs.PassUDP, quote(do: Keyword.merge(unquote(match_opts), unquote(opts)))}
  end

  defp desugar_rule(:pass, {:tcp, _meta, [match_opts]}, opts) do
    {Refract.Plugs.PassTCP, quote(do: Keyword.merge(unquote(match_opts), unquote(opts)))}
  end

  defp desugar_rule(action, {:ipv4, _meta, [match_opts]}, opts) do
    merged =
      quote do
        mo = unquote(match_opts)

        {field, map_id} =
          cond do
            Keyword.has_key?(mo, :src_in) -> {:src, Keyword.fetch!(mo, :src_in)}
            Keyword.has_key?(mo, :dst_in) -> {:dst, Keyword.fetch!(mo, :dst_in)}
            true -> raise ArgumentError, "ipv4(...) requires :src_in or :dst_in option"
          end

        Keyword.merge([map: map_id, field: field, action: unquote(action)], unquote(opts))
      end

    {Refract.Plugs.Blocklist, merged}
  end

  defp desugar_rule(action, other, _opts) do
    raise ArgumentError, "unsupported #{action} rule matcher: #{Macro.to_string(other)}"
  end

  @doc false
  defmacro __before_compile__(env) do
    mod = env.module
    declared_maps = Module.get_attribute(mod, :__refract_maps__) |> Enum.reverse()
    plug_maps = Module.get_attribute(mod, :__refract_plug_maps__) |> Enum.reverse()
    programs = Module.get_attribute(mod, :__refract_programs__) |> Enum.reverse()
    license = Module.get_attribute(mod, :__refract_license__) || "GPL"

    merged_maps = merge_maps(declared_maps, plug_maps)

    ir_module = %IR.Module{
      module: mod,
      license: license,
      maps: merged_maps,
      programs: programs
    }

    compiled = Pure.compile_ir!(ir_module)

    headers_by_prog =
      Map.new(compiled.ir.programs, fn %Program{} = p ->
        {p.name, IR.analyze_headers(p)}
      end)

    meta = %{
      license: compiled.ir.license,
      insn_counts: compiled.insn_counts,
      stack_bytes: compiled.stack_bytes,
      headers: headers_by_prog
    }

    quote do
      @__refract_elf__ unquote(compiled.elf)
      @__refract_ir__ unquote(Macro.escape(compiled.ir))
      @__refract_source_map__ unquote(Macro.escape(compiled.source_map))
      @__refract_meta__ unquote(Macro.escape(meta))

      @doc """
      Returns AOT-compiled eBPF artifacts embedded at compile time:
      `:elf`, `:ir`, `:source_map`, `:maps`, `:programs`, or `:meta`.
      """
      def __refract__(:elf), do: @__refract_elf__
      def __refract__(:ir), do: @__refract_ir__
      def __refract__(:source_map), do: @__refract_source_map__
      def __refract__(:maps), do: @__refract_ir__.maps
      def __refract__(:programs), do: @__refract_ir__.programs
      def __refract__(:meta), do: @__refract_meta__

      @doc """
      Compiles this module's IR with `debug_trace: true`, injecting the hidden
      `"__refract_debug_rb"` RingBuf and `"__refract_rb_drops___refract_debug_rb"`
      drop counter for live zero-downtime tracing.
      """
      def compile_debug(opts \\ []) when is_list(opts) do
        Refract.Compiler.Pure.compile_ir(@__refract_ir__, Keyword.put(opts, :debug_trace, true))
      end

      @doc """
      Simulates a packet or tracepoint against `hook_name` using `Refract.Sim`.
      """
      def simulate(hook_name, packet_bin, state \\ %{}) do
        Refract.Sim.run(@__refract_ir__, hook_name, packet_bin, state)
      end
    end
  end

  @doc false
  def merge_maps(declared_maps, plug_maps) do
    declared_by_name = Map.new(declared_maps, &{&1.name, &1})

    {extra_by_name, extra_order} =
      Enum.reduce(plug_maps, {%{}, []}, fn %MapDef{} = m, {acc, order} ->
        name = m.name || Atom.to_string(m.id)
        m = %{m | name: name}

        cond do
          Map.has_key?(declared_by_name, name) ->
            {acc, order}

          Map.has_key?(acc, name) ->
            merged =
              Map.update!(acc, name, fn prev ->
                %{prev | max_entries: max(prev.max_entries, m.max_entries)}
              end)

            {merged, order}

          true ->
            {Map.put(acc, name, m), [name | order]}
        end
      end)

    extra = extra_order |> Enum.reverse() |> Enum.map(&Map.fetch!(extra_by_name, &1))
    declared_maps ++ extra
  end
end
