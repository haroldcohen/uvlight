from collections.abc import Callable, Collection
from functools import partial

from patdown.core.allow_legitimate_characters import AllowLegitimateCharacters, keep_only
from patdown.core.decoded_text import DecodedText
from patdown.core.either import Either, Left, Right
from patdown.core.encoding.lone_surrogates import scan_for_lone_surrogates
from patdown.core.encoding.original_text import (
    locate_in_original_text,
    move_label_hits_to_original,
)
from patdown.core.encoding.percent_encoding import PercentDecodedText, decode_percent_encoding
from patdown.core.encoding.punycode import decode_punycode
from patdown.core.injection_error import InjectionError
from patdown.core.scan_hit import ScanHit
from patdown.core.smuggling.control_characters import scan_for_control_character_smuggling
from patdown.core.smuggling.invisible_characters import (
    AllowLegitimateInvisibleCharacters,
    scan_for_invisible_character_smuggling,
)
from patdown.core.smuggling.tag_characters import scan_for_tag_character_smuggling
from patdown.core.smuggling.variation_selectors import (
    AllowLegitimateVariationSelectors,
    scan_for_variation_selector_smuggling,
)
from patdown.core.spoofing.ascii_folding_homoglyphs import scan_for_ascii_folding_homoglyphs
from patdown.core.spoofing.bidi_controls import scan_for_bidi_spoofing
from patdown.core.spoofing.combining_mark_order import scan_for_misordered_combining_marks
from patdown.core.spoofing.cyrillic import scan_for_cyrillic_homoglyphs
from patdown.core.spoofing.fullwidth import (
    AllowLegitimateFullwidthLetters,
    scan_for_fullwidth_homoglyphs,
)
from patdown.core.spoofing.idna_dots import scan_for_idna_dot_homoglyphs
from patdown.core.spoofing.math_letters import (
    AllowLegitimateMathLetters,
    scan_for_math_letter_homoglyphs,
)

__all__ = ["validate_text"]


def validate_text(
    text: str, allow: Collection[AllowLegitimateCharacters] = frozenset()
) -> Either[list[InjectionError], str]:
    unescaped = decode_percent_encoding(text)
    decoded = decode_punycode(unescaped.text)
    errors: list[InjectionError] = []
    if unescaped.malformed:
        errors.append(
            InjectionError("Malformed percent-encoding detected", hits=list(unescaped.malformed))
        )
    if decoded.broken_labels:
        errors.append(
            InjectionError(
                "Malformed punycode detected",
                hits=move_label_hits_to_original(unescaped, list(decoded.broken_labels)),
            )
        )
    errors.extend(_find_errors_in_decoded_text(unescaped, decoded, allow))
    if errors:
        return Left(value=errors)
    return Right(value=text)


def _find_errors_in_decoded_text(
    unescaped: PercentDecodedText,
    decoded: DecodedText,
    allow: Collection[AllowLegitimateCharacters],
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
            error = InjectionError(attack, hits=hits)
            errors.extend(locate_in_original_text(error, unescaped, decoded))
    return errors
