import regex

from patdown.core.either import Either, Left, Right
from patdown.core.injection_error import InjectionError
from patdown.core.scan_hit import ScanHit

MIXED_CYRILLIC_RE = regex.compile(r"(?<=\p{Latin}\w*)\p{Cyrillic}|\p{Cyrillic}(?=\w*\p{Latin})")


def scan_for_cyrillic_homoglyphs(text: str) -> Either[InjectionError, str]:
    match = MIXED_CYRILLIC_RE.search(text)
    if match:
        index = match.start()
        char = text[match.start()]
        return Left(
            InjectionError(
                "Cyrillic homoglyphs detected",
                hits=[ScanHit(index=index, char=char, codepoint=f"U+{ord(char):04X}")],
            )
        )
    return Right(value=text)
