defmodule Refract.Plug do
  @moduledoc """
  Compile-time behaviour for composable, zero-runtime-overhead eBPF pipeline
  plugs.

  Inspired by `Plug`, every `Refract.Plug` module declares pure compile-time IR
  emission callbacks (`init/1`, optional `maps/1`, and `ir/1`). During
  compilation (AOT via `use Refract` or dynamically via
  `Refract.compile_pipeline/2`), all plugs in a hook block are fused into a
  single flat eBPF instruction stream with shared packet bounds checks.
  """

  alias Refract.IR

  @callback init(opts :: keyword()) :: term()
  @callback maps(opts :: term()) :: [IR.MapDef.t()]
  @callback ir(opts :: term()) :: [IR.Op.t()]

  @optional_callbacks [maps: 1]

  defmacro __using__(_opts) do
    quote do
      @behaviour Refract.Plug

      @impl Refract.Plug
      def init(opts), do: opts

      @impl Refract.Plug
      def maps(_opts), do: []

      defoverridable init: 1, maps: 1
    end
  end

  @doc """
  Expands a `{plug_module, raw_opts}` pair (or plug-expandable struct such as
  `~BPFC\"""...\"""`) into `{maps, ops}`, annotating every emitted
  `%Refract.IR.Op{}` with its originating `plug`, `file`, and `line`.
  """
  def expand(plug_mod, raw_opts \\ [], meta \\ [])

  def expand(%struct_mod{} = plug_struct, raw_opts, meta)
      when is_list(raw_opts) and is_list(meta) do
    Code.ensure_loaded!(struct_mod)

    if function_exported?(struct_mod, :expand_plug, 3) do
      {plug_maps, ops} = struct_mod.expand_plug(plug_struct, raw_opts, meta)
      file = Keyword.get(meta, :file)
      line = Keyword.get(meta, :line)

      annotated =
        Enum.map(ops, fn %IR.Op{} = op ->
          %{
            op
            | plug: op.plug || struct_mod,
              file: op.file || file,
              line: op.line || line
          }
        end)

      {plug_maps, annotated}
    else
      raise ArgumentError,
            "unsupported Refract plug struct #{inspect(struct_mod)} (expected a Refract.Plug module or expandable struct)"
    end
  end

  def expand(plug_mod, raw_opts, meta)
      when is_atom(plug_mod) and is_list(raw_opts) and is_list(meta) do
    Code.ensure_loaded!(plug_mod)
    initialized = plug_mod.init(raw_opts)

    plug_maps =
      if function_exported?(plug_mod, :maps, 1) do
        plug_mod.maps(initialized)
      else
        []
      end

    file = Keyword.get(meta, :file)
    line = Keyword.get(meta, :line)

    ops =
      initialized
      |> plug_mod.ir()
      |> Enum.map(fn %IR.Op{} = op ->
        %{
          op
          | plug: op.plug || plug_mod,
            file: op.file || file,
            line: op.line || line
        }
      end)

    {plug_maps, ops}
  end

  @doc """
  Normalizes port options (`:ports`, `:dport`, or `:sport`) for L4 port plugs.
  """
  def normalize_port_opts(opts) when is_list(opts) do
    {direction, raw_ports} =
      cond do
        Keyword.has_key?(opts, :dport) ->
          {:dport, Keyword.fetch!(opts, :dport)}

        Keyword.has_key?(opts, :sport) ->
          {:sport, Keyword.fetch!(opts, :sport)}

        Keyword.has_key?(opts, :ports) ->
          {Keyword.get(opts, :direction, :dport), Keyword.fetch!(opts, :ports)}

        true ->
          {:dport, []}
      end

    ports =
      case raw_ports do
        list when is_list(list) -> list
        single -> [single]
      end

    %{
      direction: direction,
      ports: ports,
      count: Keyword.get(opts, :count),
      emit: Keyword.get(opts, :emit)
    }
  end

  @doc """
  Formats a list of integer port numbers without charlist coercion (for example,
  `[53]` renders as `"[53]"` instead of `"~c\\"5\\""`).
  """
  def format_ports(ports), do: inspect(ports, charlists: :as_lists)
end
