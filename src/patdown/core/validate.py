from collections.abc import Callable, Collection
from functools import partial

from patdown.core.allow_legitimate_characters import AllowLegitimateCharacters, only
from patdown.core.decoded_text import DecodedText
from patdown.core.either import Either, Left, Right
from patdown.core.encoding_based.punycode import decode_punycode, locate_in_original_text
from patdown.core.injection_error import InjectionError
from patdown.core.scan_hit import ScanHit
from patdown.core.smuggling.invisible_characters import (
    AllowLegitimateInvisibleCharacters,
    scan_for_invisible_character_smuggling,
)
from patdown.core.smuggling.tag_characters import scan_for_tag_character_smuggling
from patdown.core.smuggling.variation_selectors import (
    AllowLegitimateVariationSelectors,
    scan_for_variation_selector_smuggling,
)
from patdown.core.spoofing.bidi_controls import scan_for_bidi_spoofing
from patdown.core.spoofing.cyrillic import scan_for_cyrillic_homoglyphs


def validate_text(
    text: str, allow: Collection[AllowLegitimateCharacters] = frozenset()
) -> Either[list[InjectionError], str]:
    decoded = decode_punycode(text)
    if isinstance(decoded, Left):
        return Left(value=[decoded.value])
    return scan_decoded_text(decoded.value, allow)


def scan_decoded_text(
    decoded: DecodedText, allow: Collection[AllowLegitimateCharacters]
) -> Either[list[InjectionError], str]:
    scanners: list[tuple[Callable[[str], list[ScanHit]], str]] = [
        (scan_for_cyrillic_homoglyphs, "Cyrillic homoglyphs detected"),
        (
            partial(
                scan_for_variation_selector_smuggling,
                allow=only(AllowLegitimateVariationSelectors, allow),
            ),
            "Variation selector smuggling detected",
        ),
        (scan_for_tag_character_smuggling, "Tag character smuggling detected"),
        (scan_for_bidi_spoofing, "Bidi spoofing detected"),
        (
            partial(
                scan_for_invisible_character_smuggling,
                allow=only(AllowLegitimateInvisibleCharacters, allow),
            ),
            "Invisible character smuggling detected",
        ),
    ]
    errors: list[InjectionError] = []
    for scan, attack in scanners:
        hits = scan(decoded.text)
        if hits:
            errors.extend(locate_in_original_text(InjectionError(attack, hits=hits), decoded))
    if errors:
        return Left(value=errors)
    return Right(value=decoded.original)
