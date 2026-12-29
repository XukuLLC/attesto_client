# Contributing

Thank you for contributing to AttestoClient. Open an issue before a large
change so the intended behavior and compatibility constraints can be agreed
first.

Run `mix precommit` before opening a pull request. Security-sensitive changes
should include regression tests for refusal paths as well as the successful
path.

## Tests

`mix test` runs against the published `attesto` release. When developing both
libraries in sibling checkouts, `ATTESTO_PATH=1 mix test` uses `../attesto`.

Some tests compare this package's output with an independent non-Elixir
implementation (PyJWT or Node's native crypto). They skip when the toolchain
is absent, so they never block a plain `mix test`. Before a release, run them
against a Python with the reference libraries installed. The system Python is
usually PEP 668 externally managed, so use a venv:

```sh
python3 -m venv .venv
.venv/bin/pip install "pyjwt[crypto]"
ATTESTO_CLIENT_PYTHON=.venv/bin/python ATTESTO_PATH=1 mix test
```

When `ATTESTO_CLIENT_PYTHON` is unset the harness uses `python3` on the
`PATH`.

`conformance/README.md` in the repository describes the MCP authorization
conformance run.

## Contributor credit

Accepted external contributions are credited by GitHub handle and pull request
in the release changelog entry that first includes them. The merge also
preserves Git commit authorship or an appropriate `Co-authored-by` trailer.

Credit is added when the contribution lands, not while it is still under
review. Security reporters may request anonymous or alternate attribution.
