<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/haroldcohen/patdown/main/docs/assets/patdown-logo.svg">
    <img src="https://raw.githubusercontent.com/haroldcohen/patdown/main/docs/assets/patdown-logo-light.svg" alt="patdown" width="480">
  </picture>
</h1>

Detects attacks hidden in text:

- **Spoofing:** homoglyphs (Cyrillic, fullwidth, math letters), bidi controls.
- **Smuggling:** invisible characters, tag characters, variation selectors, control characters.
- **Encoding:** punycode and percent-encoding are decoded, and what they hide is checked too.
- **Resolution:** path traversal, rooted paths, Windows device names, NTFS streams.

## Library

```python
from patdown import AllowLegitimateColons, Left, Right, validate

match validate("../../etc/passwd"):
    case Right(value=text):
        print("clean:", text)
    case Left(value=errors):
        for error in errors:
            print(error.error, [hit.index for hit in error.hits])
# Path traversal detected [0, 3]
```

`validate` checks for every attack, so ordinary text can be rejected: a colon can open an NTFS
stream, and Windows strips a trailing dot. Allowing flags let legitimate characters through:

```python
validate("Note: call me back")  # Left: NTFS alternate data stream detected
validate("Note: call me back", allow={AllowLegitimateColons.COLON})  # Right
```

## Command line

```console
$ patdown check "../notes"
1 attack pattern, 1 indicator

Path traversal detected
  1:1  U+002E  FULL STOP
       ../notes
       ^
$ echo "some text" | patdown check -
No attack patterns found.
$ patdown check --allow colons --allow trailing-dots-and-spaces "Note: see you tomorrow."
No attack patterns found.
```

It exits with 0 when the text is clean, 1 when it finds an attack, and 2 on wrong usage.
`patdown check --help` lists the names `--allow` takes.

## Development

```bash
uv sync                 # create the venv with dev tools
uv run pytest           # run the tests
uv run ruff check .     # lint
uv run ruff format .    # format
uv run mypy             # type-check (strict)
pre-commit install      # enable git hooks
```

## License

[Apache License 2.0](https://github.com/haroldcohen/patdown/blob/main/LICENSE). If you redistribute Patdown, keep the [NOTICE](https://github.com/haroldcohen/patdown/blob/main/NOTICE)
file. Forks may not use the name "patdown" in a way that suggests they are Patdown or
endorsed by it.
