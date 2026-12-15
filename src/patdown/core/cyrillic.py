import regex

from patdown.core.either import Either, Left, Right
from patdown.core.injection_error import InjectionError

MIXED_CYRILLIC_RE = regex.compile(r"\b(?=\w*\p{Latin})(?=\w*\p{Cyrillic})\w+\b")


def scan_cyrillic(text: str) -> Either[InjectionError, str]:
    match = MIXED_CYRILLIC_RE.search(text)
    if match:
        return Left(InjectionError("Cyrillic characters detected"))
    return Right(value=text)
