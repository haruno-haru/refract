defmodule Refract.MixProject do
  use Mix.Project

  @app :refract
  @version "0.1.0"
  @github_url "https://github.com/haruno-haru/refract"

  def project do
    [
      app: @app,
      version: @version,
      elixir: "~> 1.17",
      start_permanent: Mix.env() == :prod,
      compilers: [:refract_nif] ++ Mix.compilers(),
      deps: deps(),
      dialyzer: dialyzer(),
      source_url: @github_url,
      homepage_url: @github_url,
      description: description(),
      package: package(),
      docs: docs()
    ]
  end

  def application do
    [
      extra_applications: [:logger, :crypto]
    ]
  end

  defp deps do
    [
      {:ex_doc, "~> 0.34", only: :docs, runtime: false},
      {:dialyxir, "~> 1.4", only: [:dev, :test], runtime: false}
    ]
  end

  defp dialyzer do
    [
      flags: [:extra_return, :missing_return, :error_handling, :unknown],
      plt_add_apps: [:mix]
    ]
  end

  defp description do
    "Pure-Elixir eBPF compiler, fused Plug pipeline DSL, and OTP-managed libbpf runtime."
  end

  defp package do
    [
      name: to_string(@app),
      files: ~w(
        lib
        c_src
        Makefile
        .formatter.exs
        mix.exs
        README.md
        LICENSE
      ),
      licenses: ["MIT"],
      links: %{"GitHub" => @github_url}
    ]
  end

  defp docs do
    [
      main: "readme",
      source_ref: "v#{@version}",
      source_url_pattern: "#{@github_url}/blob/v#{@version}/refract/%{path}#L%{line}",
      extras: ["README.md"]
    ]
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
