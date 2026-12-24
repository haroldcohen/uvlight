from collections.abc import Callable
from functools import partial

from patdown.core.either import Either, Left, Right
from patdown.core.injection_error import InjectionError
from patdown.core.path.alternate_data_streams import scan_for_alternate_data_streams
from patdown.core.path.dot_and_slash_homoglyphs import scan_for_dot_and_slash_homoglyphs
from patdown.core.path.percent_encoding import decode_percent_encoding, move_hits_to_original
from patdown.core.path.reserved_device_names import scan_for_reserved_device_names
from patdown.core.path.rooted import scan_for_rooted_path
from patdown.core.path.short_names import scan_for_short_names
from patdown.core.path.trailing_dots_or_spaces import scan_for_trailing_dots_or_spaces
from patdown.core.path.traversal import scan_for_path_traversal
from patdown.core.scan_hit import ScanHit
from patdown.core.text.encoding_based.lone_surrogates import scan_for_lone_surrogates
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
from patdown.core.text.spoofing.math_letters import (
    AllowLegitimateMathLetters,
    scan_for_math_letter_homoglyphs,
)

__all__ = ["validate_path"]


def validate_path(path: str) -> Either[list[InjectionError], str]:
    """Check a path for spoofing, smuggling and path traversal.

    Punycode decoding and the IDNA dot check are left out: they are about
    domain names, not paths.
    """
    scanners: list[tuple[Callable[[str], list[ScanHit]], str]] = [
        (scan_for_cyrillic_homoglyphs, "Cyrillic homoglyphs detected"),
        (
            partial(scan_for_fullwidth_homoglyphs, allow=AllowLegitimateFullwidthLetters(0)),
            "Fullwidth homoglyphs detected",
        ),
        (
            partial(scan_for_math_letter_homoglyphs, allow=AllowLegitimateMathLetters(0)),
            "Math letter homoglyphs detected",
        ),
        (scan_for_ascii_folding_homoglyphs, "ASCII folding homoglyphs detected"),
        (scan_for_misordered_combining_marks, "Misordered combining marks detected"),
        (
            partial(
                scan_for_variation_selector_smuggling, allow=AllowLegitimateVariationSelectors(0)
            ),
            "Variation selector smuggling detected",
        ),
        (scan_for_tag_character_smuggling, "Tag character smuggling detected"),
        (scan_for_bidi_spoofing, "Bidi spoofing detected"),
        (
            partial(
                scan_for_invisible_character_smuggling, allow=AllowLegitimateInvisibleCharacters(0)
            ),
            "Invisible character smuggling detected",
        ),
        (scan_for_control_character_smuggling, "Control character smuggling detected"),
        (scan_for_lone_surrogates, "Lone surrogates detected"),
        (scan_for_dot_and_slash_homoglyphs, "Dot and slash homoglyphs detected"),
        (scan_for_rooted_path, "Rooted path detected"),
        (scan_for_path_traversal, "Path traversal detected"),
        (scan_for_reserved_device_names, "Reserved device name detected"),
        (scan_for_alternate_data_streams, "NTFS alternate data stream detected"),
        (scan_for_trailing_dots_or_spaces, "Trailing dots or spaces detected"),
        (scan_for_short_names, "8.3 short name detected"),
    ]
    decoded = decode_percent_encoding(path)
    errors: list[InjectionError] = []
    if decoded.malformed:
        errors.append(
            InjectionError("Malformed percent-encoding detected", hits=list(decoded.malformed))
        )
    for scan, attack in scanners:
        hits = scan(decoded.text)
        if hits:
            errors.append(InjectionError(attack, hits=move_hits_to_original(decoded, hits)))
    if errors:
        return Left(value=errors)
    return Right(value=path)
