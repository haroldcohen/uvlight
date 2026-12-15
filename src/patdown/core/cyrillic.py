import re

from patdown.core.either import Either, Left, Right
from patdown.core.injection_error import InjectionError

CYRILLIC_RE = re.compile(r"[Ѐ-ӿԀ-ԯᲀ-᲏ⷠ-ⷿꙀ-ꚟ\U0001E030-\U0001E08F]+")

def scan_cyrillic(text: str) ->  Either[InjectionError, str]:
    match = CYRILLIC_RE.search(text)
    if match:
        return Left(InjectionError("Cyrillic characters detected"))
    return Right(value=text)
