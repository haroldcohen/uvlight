from patdown.core.cyrillic import scan_cyrillic
from patdown.core.either import Either, Right
from patdown.core.injection_error import InjectionError


def validate_text(text: str) -> Either[InjectionError, str]:
    return Right(value=text).bind(scan_cyrillic)
