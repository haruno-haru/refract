defmodule RefractC.MixProject do
  use Mix.Project

  def project do
    [
      app: :refract_c,
      version: "0.1.0",
      elixir: "~> 1.17",
      description:
        "Optional C CO-RE (memfd + clang + cached vmlinux.h) eBPF compiler companion for Refract",
      start_permanent: Mix.env() == :prod,
      deps: deps()
    ]
  end

  def application do
    [
      extra_applications: [:logger]
    ]
  end

  defp deps do
    [
      {:refract, path: "../refract"}
    ]
  end
end
