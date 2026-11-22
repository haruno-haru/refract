defmodule RefractC.MixProject do
  use Mix.Project

  @app :refract_c
  @version "0.1.0"
  @github_url "https://github.com/haruno-haru/refract"

  def project do
    [
      app: @app,
      version: @version,
      elixir: "~> 1.17",
      start_permanent: Mix.env() == :prod,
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
      extra_applications: [:logger]
    ]
  end

  # Set REFRACT_PATH to develop against a custom checkout of refract, or set
  # HEX_BUILD=1 when building/publishing the Hex package tarball.
  defp refract_dep do
    case System.get_env("REFRACT_PATH") do
      nil ->
        if File.dir?("../refract") and System.get_env("HEX_BUILD") != "1" do
          {:refract, path: "../refract"}
        else
          {:refract, "~> 0.1.0"}
        end

      path ->
        {:refract, path: path, override: true}
    end
  end

  defp deps do
    [
      refract_dep(),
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
    "Optional C CO-RE eBPF compiler companion for Refract with inline ~BPFC blocks, typed globals, BPF linking, and C TLSSNI."
  end

  defp package do
    [
      name: to_string(@app),
      files: ~w(
        lib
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
      source_url_pattern: "#{@github_url}/blob/v#{@version}/refract_c/%{path}#L%{line}",
      extras: ["README.md"]
    ]
  end
end
