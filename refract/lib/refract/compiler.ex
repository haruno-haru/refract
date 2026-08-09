defmodule Refract.Compiler do
  @moduledoc """
  Behaviour for eBPF compiler backends invoked by `use Refract, compiler: Module`.

      defmodule MyCustomCompiler do
        @behaviour Refract.Compiler

        @impl true
        def compile_ir(ir_module, opts) do
          Refract.Compiler.Pure.compile_ir(ir_module, opts)
        end
      end

      defmodule MyPolicy do
        use Refract, compiler: MyCustomCompiler

        xdp :ingress do
          default :pass
        end
      end

  Defaults to `Refract.Compiler.Pure` when `:compiler` is omitted.
  """

  @type compile_result :: %{
          required(:elf) => binary(),
          required(:ir) => Refract.IR.Module.t(),
          optional(:c_source) => String.t(),
          optional(:source_map) => map(),
          optional(:insn_counts) => map(),
          optional(:stack_bytes) => map(),
          optional(:elapsed_us) => non_neg_integer()
        }

  @doc """
  Compiles a `%Refract.IR.Module{}` into an ELF64 `bpfel` binary and metadata map.
  """
  @callback compile_ir(Refract.IR.Module.t(), keyword()) ::
              {:ok, compile_result()} | {:error, term()}
end
