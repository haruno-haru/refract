defmodule Refract.MixProject do
  use Mix.Project

  @app :refract
  @version "0.1.0"
  @github_url "https://github.com/haruno-haru/refract"
  @precompiler_url "#{@github_url}/releases/download/v#{@version}/@{artefact_filename}"

  def project do
    [
      app: @app,
      version: @version,
      elixir: "~> 1.17",
      start_permanent: Mix.env() == :prod,
      compilers: [:elixir_make] ++ Mix.compilers(),
      make_precompiler: {:nif, CCPrecompiler},
      make_precompiler_url: @precompiler_url,
      make_precompiler_filename: "refract_nif",
      make_precompiler_priv_paths: ["refract_nif.so"],
      make_precompiler_nif_versions: [versions: ["2.17"]],
      make_force_build: force_build?(),
      make_clean: ["clean"],
      cc_precompiler: cc_precompiler_config(),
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

  defp force_build? do
    Mix.env() in [:dev, :test] or
      System.get_env("REFRACT_BUILD") in ["1", "true"] or
      String.ends_with?(@version, "-dev") or
      not File.exists?(Path.join(__DIR__, "checksum.exs"))
  end

  defp cc_precompiler_config do
    only_listed? =
      :os.type() != {:unix, :linux} or
        System.get_env("CC_PRECOMPILER_PRECOMPILE_ONLY_LOCAL") == "true"

    x86_gnu = "x86_64-linux-gnu-gcc"
    arm_gnu = "aarch64-linux-gnu-gcc"
    x86_musl = "x86_64-alpine-linux-musl-gcc"
    arm_musl = "aarch64-alpine-linux-musl-gcc"

    [
      only_listed_targets: only_listed?,
      cleanup: "clean",
      compilers: %{
        {:unix, :linux} => %{
          "x86_64-linux-gnu" => {x86_gnu, x86_gnu},
          "aarch64-linux-gnu" => {arm_gnu, arm_gnu},
          "x86_64-linux-musl" => {x86_musl, x86_musl},
          "aarch64-linux-musl" => {arm_musl, arm_musl}
        }
      }
    ]
  end

  defp deps do
    [
      {:elixir_make, "~> 0.10", runtime: false},
      {:cc_precompiler, "~> 0.1", runtime: false},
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
        checksum.exs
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
