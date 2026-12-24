import regex

from patdown.core.scan_hit import ScanHit, create_scan_hit

# Surrogates (U+D800-DFFF) are UTF-16 code units, not characters. A Python
# str holds them only from broken input: a JSON "\ud800" escape, or bytes that
# are not UTF-8 decoded with surrogateescape. A pair stays two code points, so
# every one is lone. They do not encode to UTF-8, and a reader that replaces
# them with U+FFFD reads other text than the one checked here.
LONE_SURROGATE_RE = regex.compile(r"\p{Cs}")


def scan_for_lone_surrogates(text: str) -> list[ScanHit]:
    return [
        create_scan_hit(match.start(), text[match.start()])
        for match in LONE_SURROGATE_RE.finditer(text)
    ]
