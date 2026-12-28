from dataclasses import dataclass


@dataclass(frozen=True)
class ScanHit:
    index: int
    char: str
    codepoint: str


def create_scan_hit(index: int, char: str) -> ScanHit:
    """A hit on `char` at `index`, its code point written as U+XXXX."""
    return ScanHit(index=index, char=char, codepoint=format_codepoint(char))


def format_codepoint(char: str) -> str:
    return f"U+{ord(char):04X}"
