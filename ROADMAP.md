# Roadmap

No order or priority yet.

## Needs a design first
- Per-input entry points: `validate_url`, `validate_config_value`, `validate_csv_cell`.

## Text
- Braille blank U+2800: invisible check or a blank lookalike check (NBSP, U+2000-U+200A, U+3000).
- Pin U+115F and U+1160 with tests: caught, not pinned.
- Unassigned code points (`\p{Cn}`), and pinning or documenting the Unicode version.
- Rare compatibility forms that fold to ASCII: long s, Kelvin sign, ligatures. Not `ß` or `İ`.
- ASCII-only case matching in the device name, `file:` and `xn--` patterns.

## URLs
- CRLF and header injection: raw, URL-encoded, double-encoded, escaped.
- Dangerous schemes, including a leading control character or space.
- Parser confusion: `@` userinfo, backslash in the authority.
- Double and multiple percent-encoding.
- Overlong UTF-8.
- IP obfuscation in a hostname: hex, decimal, octal, short form, IPv4-mapped IPv6.

## Config files
- XXE and entity expansion.
- Log4Shell lookups, including obfuscated ones.
- Template injection: Jinja, Twig, EL, ERB, Thymeleaf.
- Shell metacharacters and command substitution.
- Prototype pollution keys.
- A newline in a single-line value.
- CSV formula injection, including fullwidth variants.

## Output
- Report function. Design pending.
- SARIF. Parked.
