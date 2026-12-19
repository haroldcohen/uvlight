import regex

from patdown.core.scan_hit import ScanHit

MIXED_CYRILLIC_RE = regex.compile(r"(?<=\p{Latin}\w*)\p{Cyrillic}|\p{Cyrillic}(?=\w*\p{Latin})")


def scan_for_cyrillic_homoglyphs(text: str) -> list[ScanHit]:
    match = MIXED_CYRILLIC_RE.search(text)
    if match:
        index = match.start()
        char = text[index]
        return [ScanHit(index=index, char=char, codepoint=f"U+{ord(char):04X}")]
    return []
