# Roadmap

No order or priority yet.

## Needs a design first
- Per-input entry points: `validate_url`, `validate_path`, `validate_config_value`, `validate_csv_cell`.

## URLs
- CRLF and header injection: raw, URL-encoded, double-encoded, escaped.
- Dangerous schemes, including a leading control character or space.
- Parser confusion: `@` userinfo, backslash in the authority.
- Double and multiple percent-encoding.
- Overlong UTF-8.
- IP obfuscation in a hostname: hex, decimal, octal, short form, IPv4-mapped IPv6.

## Paths
- Traversal, including `..;/`.
- Encoded traversal: single, double, overlong UTF-8.
- Lookalike dots and slashes.
- Absolute or rooted paths: POSIX, drive, UNC, `\\?\`, home, `file:`.
- Null byte truncation.
- Windows reserved device names.
- NTFS alternate data streams.
- Trailing dots or spaces.
- 8.3 short names.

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
