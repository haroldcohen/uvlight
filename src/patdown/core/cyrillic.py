import regex

from patdown.core.either import Either, Left, Right
from patdown.core.injection_error import InjectionError

CYRILLIC_RE = regex.compile(r"\p{Script=Cyrillic}")

def scan_cyrillic(text: str) ->  Either[InjectionError, str]:
    match = CYRILLIC_RE.search(text)
    if match:
        return Left(InjectionError("Cyrillic characters detected"))
    return Right(value=text)
