from collections.abc import Collection
from functools import partial

from patdown.core.allow_legitimate_characters import AllowLegitimateCharacters, only
from patdown.core.either import Either, Right
from patdown.core.encoding_based.punycode import scan_for_punycode_spoofing
from patdown.core.injection_error import InjectionError
from patdown.core.smuggling.invisible_characters import (
    AllowLegitimateInvisibleCharacters,
    scan_for_invisible_character_smuggling,
)
from patdown.core.smuggling.tag_characters import scan_for_tag_character_smuggling
from patdown.core.smuggling.variation_selectors import scan_for_variation_selector_smuggling
from patdown.core.spoofing.bidi_controls import scan_for_bidi_spoofing
from patdown.core.spoofing.cyrillic import scan_for_cyrillic_homoglyphs


def validate_text(
    text: str, allow: Collection[AllowLegitimateCharacters] = frozenset()
) -> Either[InjectionError, str]:
    return (
        Right(value=text)
        .bind(scan_for_cyrillic_homoglyphs)
        .bind(scan_for_variation_selector_smuggling)
        .bind(scan_for_tag_character_smuggling)
        .bind(scan_for_bidi_spoofing)
        .bind(
            partial(
                scan_for_invisible_character_smuggling,
                allow=only(AllowLegitimateInvisibleCharacters, allow),
            )
        )
        # Decoded labels get no allowances: the caller vouched for their own
        # text, not for what a domain name decodes to.
        .bind(partial(scan_for_punycode_spoofing, check=validate_text))
    )
