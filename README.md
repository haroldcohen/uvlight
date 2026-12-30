<h1 align="center">
  <img src="https://raw.githubusercontent.com/haroldcohen/uvlight/main/docs/assets/uvlight-logo.svg" alt="uvlight" width="480">
</h1>

Detects attacks hidden in text:

- **Spoofing:** homoglyphs (Cyrillic, fullwidth, math letters), bidi controls.
- **Smuggling:** invisible characters, tag characters, variation selectors, control characters.
- **Encoding:** punycode and percent-encoding are decoded, and what they hide is checked too.
- **Resolution:** path traversal, rooted paths, Windows device names, NTFS streams.

## Library

```python
from uvlight import AllowLegitimateColons, Left, Right, validate

print("paypal.com" == "pаypal.com")
# False

match validate("pаypal.com"):
    case Right(value=text):
        print("clean:", text)
    case Left(value=errors):
        for error in errors:
            print(error.error, [hit.index for hit in error.hits])
# Cyrillic homoglyphs detected [1]
```

`validate` checks for every attack, so ordinary text can be rejected: a colon can open an NTFS
stream, and Windows strips a trailing dot. Allowing flags let legitimate characters through:

```python
validate("Note: call me back")  # Left: NTFS alternate data stream detected
validate("Note: call me back", allow={AllowLegitimateColons.COLON})  # Right
```

## Command line

```console
$ uvlight reveal "pаypal.com"
1 attack pattern, 1 indicator

Cyrillic homoglyphs detected
  1:2  U+0430  CYRILLIC SMALL LETTER A
       p<U+0430>ypal.com
        ^^^^^^^^
$ echo "some text" | uvlight reveal -
No attack patterns found.
$ uvlight reveal --allow colons --allow trailing-dots-and-spaces "Note: see you tomorrow."
No attack patterns found.
```

It exits with 0 when the text is clean, 1 when it finds an attack, and 2 on wrong usage.
`uvlight reveal --help` lists the names `--allow` takes.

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

[Apache License 2.0](https://github.com/haroldcohen/uvlight/blob/main/LICENSE). If you redistribute Uvlight, keep the [NOTICE](https://github.com/haroldcohen/uvlight/blob/main/NOTICE)
file. Forks may not use the name "uvlight" in a way that suggests they are Uvlight or
endorsed by it.
