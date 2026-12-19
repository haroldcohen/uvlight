from dataclasses import dataclass


@dataclass(frozen=True)
class ScanHit:
    index: int
    char: str
    codepoint: str

    @classmethod
    def of(cls, index: int, char: str) -> ScanHit:
        """A hit on `char` at `index`, its code point written as U+XXXX."""
        return cls(index=index, char=char, codepoint=f"U+{ord(char):04X}")
