# Used by "mix format"
locals_without_parens = [
  counter: 1,
  blocklist: 1,
  blocklist: 2,
  allowlist: 1,
  allowlist: 2,
  stream: 1,
  stream: 2,
  global: 2,
  global: 3,
  c_preamble: 1,
  plug: 1,
  plug: 2,
  drop: 1,
  drop: 2,
  pass: 1,
  pass: 2,
  default: 1,
  scope: 2,
  xdp: 2,
  xdp: 3,
  tcx: 2,
  tcx: 3,
  cgroup: 2,
  cgroup: 3,
  trace: 2,
  trace: 3
]

[
  inputs: ["{mix,.formatter}.exs", "{config,lib,test}/**/*.{ex,exs}"],
  locals_without_parens: locals_without_parens,
  export: [locals_without_parens: locals_without_parens]
]
