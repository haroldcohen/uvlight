import regex

from patdown.core.scan_hit import ScanHit, create_scan_hit

MIXED_CYRILLIC_RE = regex.compile(r"(?<=\p{Latin}\w*)\p{Cyrillic}|\p{Cyrillic}(?=\w*\p{Latin})")


def scan_for_cyrillic_homoglyphs(text: str) -> list[ScanHit]:
    return [
        create_scan_hit(match.start(), text[match.start()])
        for match in MIXED_CYRILLIC_RE.finditer(text)
    ]
