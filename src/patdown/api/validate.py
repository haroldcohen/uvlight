from collections.abc import Callable, Collection
from functools import partial

from patdown.core.detection.allow_legitimate_characters import AllowLegitimateCharacters, keep_only
from patdown.core.detection.encoding.decoded_text import DecodedText
from patdown.core.detection.encoding.lone_surrogates import scan_for_lone_surrogates
from patdown.core.detection.encoding.original_text import (
    locate_in_original_text,
    move_label_hits_to_original,
)
from patdown.core.detection.encoding.percent_encoding import (
    PercentDecodedText,
    decode_percent_encoding,
)
from patdown.core.detection.encoding.punycode import decode_punycode
from patdown.core.detection.resolution.alternate_data_streams import (
    AllowLegitimateColons,
    scan_for_alternate_data_streams,
)
from patdown.core.detection.resolution.reserved_device_names import scan_for_reserved_device_names
from patdown.core.detection.resolution.rooted import (
    AllowLegitimateLeadingSlashes,
    scan_for_rooted_path,
)
from patdown.core.detection.resolution.short_names import scan_for_short_names
from patdown.core.detection.resolution.trailing_dots_or_spaces import (
    AllowLegitimateTrailingDotsAndSpaces,
    scan_for_trailing_dots_or_spaces,
)
from patdown.core.detection.resolution.traversal import scan_for_path_traversal
from patdown.core.detection.smuggling.control_characters import scan_for_control_character_smuggling
from patdown.core.detection.smuggling.invisible_characters import (
    AllowLegitimateInvisibleCharacters,
    scan_for_invisible_character_smuggling,
)
from patdown.core.detection.smuggling.tag_characters import scan_for_tag_character_smuggling
from patdown.core.detection.smuggling.variation_selectors import (
    AllowLegitimateVariationSelectors,
    scan_for_variation_selector_smuggling,
)
from patdown.core.detection.spoofing.ascii_folding_homoglyphs import (
    scan_for_ascii_folding_homoglyphs,
)
from patdown.core.detection.spoofing.bidi_controls import scan_for_bidi_spoofing
from patdown.core.detection.spoofing.combining_mark_order import scan_for_misordered_combining_marks
from patdown.core.detection.spoofing.cyrillic import scan_for_cyrillic_homoglyphs
from patdown.core.detection.spoofing.dot_and_slash_homoglyphs import (
    scan_for_dot_and_slash_homoglyphs,
)
from patdown.core.detection.spoofing.fullwidth import (
    AllowLegitimateFullwidthLetters,
    scan_for_fullwidth_homoglyphs,
)
from patdown.core.detection.spoofing.idna_dots import scan_for_idna_dot_homoglyphs
from patdown.core.detection.spoofing.math_letters import (
    AllowLegitimateMathLetters,
    scan_for_math_letter_homoglyphs,
)
from patdown.core.either import Either, Left, Right
from patdown.core.injection_error import InjectionError
from patdown.core.scan_hit import ScanHit

__all__ = ["validate"]


def validate(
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
        (scan_for_dot_and_slash_homoglyphs, "Dot and slash homoglyphs detected"),
        (
            partial(scan_for_rooted_path, allow=keep_only(AllowLegitimateLeadingSlashes, allow)),
            "Rooted path detected",
        ),
        (scan_for_path_traversal, "Path traversal detected"),
        (scan_for_reserved_device_names, "Reserved device name detected"),
        (
            partial(scan_for_alternate_data_streams, allow=keep_only(AllowLegitimateColons, allow)),
            "NTFS alternate data stream detected",
        ),
        (
            partial(
                scan_for_trailing_dots_or_spaces,
                allow=keep_only(AllowLegitimateTrailingDotsAndSpaces, allow),
            ),
            "Trailing dots or spaces detected",
        ),
        (scan_for_short_names, "8.3 short name detected"),
    ]
    errors: list[InjectionError] = []
    for scan, attack in scanners:
        error = InjectionError(attack, hits=scan(decoded.text))
        errors.extend(locate_in_original_text(error, unescaped, decoded))
    return errors
