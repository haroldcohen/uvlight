from collections.abc import Callable, Collection
from functools import partial

from patdown.core.allow_legitimate_characters import AllowLegitimateCharacters, keep_only
from patdown.core.decoded_text import DecodedText
from patdown.core.either import Either, Left, Right
from patdown.core.injection_error import InjectionError
from patdown.core.scan_hit import ScanHit
from patdown.core.text.encoding_based.lone_surrogates import scan_for_lone_surrogates
from patdown.core.text.encoding_based.punycode import decode_punycode, locate_in_original_text
from patdown.core.text.smuggling.control_characters import scan_for_control_character_smuggling
from patdown.core.text.smuggling.invisible_characters import (
    AllowLegitimateInvisibleCharacters,
    scan_for_invisible_character_smuggling,
)
from patdown.core.text.smuggling.tag_characters import scan_for_tag_character_smuggling
from patdown.core.text.smuggling.variation_selectors import (
    AllowLegitimateVariationSelectors,
    scan_for_variation_selector_smuggling,
)
from patdown.core.text.spoofing.ascii_folding_homoglyphs import scan_for_ascii_folding_homoglyphs
from patdown.core.text.spoofing.bidi_controls import scan_for_bidi_spoofing
from patdown.core.text.spoofing.combining_mark_order import scan_for_misordered_combining_marks
from patdown.core.text.spoofing.cyrillic import scan_for_cyrillic_homoglyphs
from patdown.core.text.spoofing.fullwidth import (
    AllowLegitimateFullwidthLetters,
    scan_for_fullwidth_homoglyphs,
)
from patdown.core.text.spoofing.idna_dots import scan_for_idna_dot_homoglyphs
from patdown.core.text.spoofing.math_letters import (
    AllowLegitimateMathLetters,
    scan_for_math_letter_homoglyphs,
)

__all__ = ["validate_text"]


def validate_text(
    text: str, allow: Collection[AllowLegitimateCharacters] = frozenset()
) -> Either[list[InjectionError], str]:
    decoded = decode_punycode(text)
    errors: list[InjectionError] = []
    if decoded.broken_labels:
        errors.append(
            InjectionError("Malformed punycode detected", hits=list(decoded.broken_labels))
        )
    errors.extend(_find_errors_in_decoded_text(decoded, allow))
    if errors:
        return Left(value=errors)
    return Right(value=text)


def _find_errors_in_decoded_text(
    decoded: DecodedText, allow: Collection[AllowLegitimateCharacters]
) -> list[InjectionError]:
    scanners: list[tuple[Callable[[str], list[ScanHit]], str]] = [
        (scan_for_cyrillic_homoglyphs, "Cyrillic homoglyphs detected"),
        (
            partial(
                scan_for_fullwidth_homoglyphs,
                allow=keep_only(AllowLegitimateFullwidthLetters, allow),
            ),
            "Fullwidth homoglyphs detected",
        ),
        (
            partial(
                scan_for_math_letter_homoglyphs,
                allow=keep_only(AllowLegitimateMathLetters, allow),
            ),
            "Math letter homoglyphs detected",
        ),
        (scan_for_ascii_folding_homoglyphs, "ASCII folding homoglyphs detected"),
        (scan_for_misordered_combining_marks, "Misordered combining marks detected"),
        (scan_for_idna_dot_homoglyphs, "IDNA dot homoglyphs detected"),
        (
            partial(
                scan_for_variation_selector_smuggling,
                allow=keep_only(AllowLegitimateVariationSelectors, allow),
            ),
            "Variation selector smuggling detected",
        ),
        (scan_for_tag_character_smuggling, "Tag character smuggling detected"),
        (scan_for_bidi_spoofing, "Bidi spoofing detected"),
        (
            partial(
                scan_for_invisible_character_smuggling,
                allow=keep_only(AllowLegitimateInvisibleCharacters, allow),
            ),
            "Invisible character smuggling detected",
        ),
        (scan_for_control_character_smuggling, "Control character smuggling detected"),
        (scan_for_lone_surrogates, "Lone surrogates detected"),
    ]
    errors: list[InjectionError] = []
    for scan, attack in scanners:
        hits = scan(decoded.text)
        if hits:
            errors.extend(locate_in_original_text(InjectionError(attack, hits=hits), decoded))
    return errors
