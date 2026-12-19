from collections.abc import Callable, Collection
from dataclasses import replace
from functools import partial

from patdown.core.allow_legitimate_characters import AllowLegitimateCharacters, only
from patdown.core.decoded_text import DecodedText
from patdown.core.either import Either, Left, Right
from patdown.core.encoding_based.punycode import decode_punycode
from patdown.core.injection_error import InjectionError
from patdown.core.smuggling.invisible_characters import (
    AllowLegitimateInvisibleCharacters,
    scan_for_invisible_character_smuggling,
)
from patdown.core.smuggling.tag_characters import scan_for_tag_character_smuggling
from patdown.core.smuggling.variation_selectors import scan_for_variation_selector_smuggling
from patdown.core.spoofing.bidi_controls import scan_for_bidi_spoofing
from patdown.core.spoofing.cyrillic import scan_for_cyrillic_homoglyphs

type Scan = Callable[[str], Either[InjectionError, str]]


def validate_text(
    text: str, allow: Collection[AllowLegitimateCharacters] = frozenset()
) -> Either[InjectionError, str]:
    return (
        decode_punycode(text)
        .bind(on_decoded(scan_for_cyrillic_homoglyphs))
        .bind(on_decoded(scan_for_variation_selector_smuggling))
        .bind(on_decoded(scan_for_tag_character_smuggling))
        .bind(on_decoded(scan_for_bidi_spoofing))
        .bind(
            partial(
                scan_decoded_for_invisible_character_smuggling,
                allow=only(AllowLegitimateInvisibleCharacters, allow),
            )
        )
        .map(lambda decoded: decoded.original)
    )


def on_decoded(scan: Scan) -> Callable[[DecodedText], Either[InjectionError, DecodedText]]:
    """Run `scan` on the decoded text; point its hit back into the original text."""

    def scan_decoded(decoded: DecodedText) -> Either[InjectionError, DecodedText]:
        result = scan(decoded.text)
        if isinstance(result, Right):
            return Right(value=decoded)
        error = result.value
        hit = error.hits[0]
        label = decoded.label_at(hit.index)
        if label:
            return Left(
                InjectionError(
                    f"{error.error} in a punycode label",
                    hits=[replace(hit, index=label.original.start)],
                )
            )
        return Left(
            InjectionError(
                error.error, hits=[replace(hit, index=decoded.original_index(hit.index))]
            )
        )

    return scan_decoded


def scan_decoded_for_invisible_character_smuggling(
    decoded: DecodedText, allow: AllowLegitimateInvisibleCharacters
) -> Either[InjectionError, DecodedText]:
    labels = [label.decoded for label in decoded.labels]
    scan = partial(scan_for_invisible_character_smuggling, allow=allow, labels=labels)
    return on_decoded(scan)(decoded)
