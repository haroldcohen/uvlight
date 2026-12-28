# Roadmap

No order or priority yet.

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
- SARIF. Parked.
