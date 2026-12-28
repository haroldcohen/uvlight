import regex

from patdown.core.scan_hit import ScanHit, create_scan_hit

# IDNA (UTS 46) turns three dots into the full stop that separates domain
# labels: the ideographic full stop, the halfwidth ideographic full stop and
# the fullwidth full stop, which is left to the dot and slash scanner. A domain
# written with one opens the real domain yet slips past a filter that matches
# it with a full stop. The ideographic full stop also ends every Chinese and
# Japanese sentence, so a dot counts only between a letter or digit and an
# ASCII letter or digit, as before a top-level domain.
IDNA_DOT_RE = regex.compile(
    r"(?<=[\p{L}\p{Nd}])"
    r"[\N{IDEOGRAPHIC FULL STOP}\N{HALFWIDTH IDEOGRAPHIC FULL STOP}]"
    r"(?=[a-zA-Z0-9])"
)


def scan_for_idna_dot_homoglyphs(text: str) -> list[ScanHit]:
    return [
        create_scan_hit(match.start(), text[match.start()]) for match in IDNA_DOT_RE.finditer(text)
    ]
