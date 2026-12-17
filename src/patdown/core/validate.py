from collections.abc import Collection
from functools import partial

from patdown.core.allow_legitimate_characters import AllowLegitimateCharacters, only
from patdown.core.either import Either, Right
from patdown.core.injection_error import InjectionError
from patdown.core.smuggling.invisible_characters import (
    AllowLegitimateInvisibleCharacters,
    scan_invisible_characters,
)
from patdown.core.smuggling.tag_characters import scan_tag_characters
from patdown.core.smuggling.variation_selectors import scan_variation_selectors
from patdown.core.spoofing.bidi_controls import scan_bidi_controls
from patdown.core.spoofing.cyrillic import scan_cyrillic


def validate_text(
    text: str, allow: Collection[AllowLegitimateCharacters] = frozenset()
) -> Either[InjectionError, str]:
    return (
        Right(value=text)
        .bind(scan_cyrillic)
        .bind(scan_variation_selectors)
        .bind(scan_tag_characters)
        .bind(scan_bidi_controls)
        .bind(
            partial(
                scan_invisible_characters, allow=only(AllowLegitimateInvisibleCharacters, allow)
            )
        )
    )
