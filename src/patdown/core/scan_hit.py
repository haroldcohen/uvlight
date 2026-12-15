from dataclasses import dataclass


@dataclass(frozen=True)
class ScanHit:
    index: int
    char: str
    codepoint: str
