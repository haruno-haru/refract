defmodule Refract.MixProject do
  use Mix.Project

  def project do
    [
      app: :refract,
      version: "0.1.0",
      elixir: "~> 1.17",
      description: "live-compiled, hot-swappable eBPF runtime for Elixir/BEAM",
      start_permanent: Mix.env() == :prod,
      compilers: [:refract_nif] ++ Mix.compilers(),
      deps: deps()
    ]
  end

  def application do
    [
      extra_applications: [:logger, :crypto]
    ]
  end

  defp deps do
    []
  end
end

defmodule Mix.Tasks.Compile.RefractNif do
  use Mix.Task.Compiler

  @impl true
  def run(_args) do
    case :os.type() do
      {:unix, :linux} ->
        {out, status} = System.cmd("make", [], cd: project_dir(), stderr_to_stdout: true)
        if out != "", do: IO.write(out)

        if status == 0 do
          Mix.Project.build_structure()
          {:ok, []}
        else
          Mix.raise("Failed to build refract_nif.so (exit #{status})")
        end

      _other ->
        {:noop, []}
    end
  end

  @impl true
  def clean do
    case :os.type() do
      {:unix, :linux} ->
        System.cmd("make", ["clean"], cd: project_dir(), stderr_to_stdout: true)
        :ok

      _other ->
        :ok
    end
  end

  defp project_dir do
    case Mix.Project.project_file() do
      nil -> File.cwd!()
      path -> Path.dirname(path)
    end
  end
end
