# patdown

Fast, dependency-free detection of Unicode and text spoofing:
homoglyphs and mixed scripts (e.g. Cyrillic lookalikes), punycode, bidi overrides,
invisible characters, and more.

Usable as a library, a CLI, and middleware.

## Development

```bash
uv sync                 # create the venv with dev tools
uv run pytest           # run the tests
uv run ruff check .     # lint
uv run ruff format .    # format
uv run mypy             # type-check (strict)
pre-commit install      # enable git hooks
```

The package has no runtime dependencies.
