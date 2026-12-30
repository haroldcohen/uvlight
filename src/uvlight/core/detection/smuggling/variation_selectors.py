from enum import auto
from functools import cache

import regex

from uvlight.core.detection.allow_legitimate_characters import AllowLegitimateCharacters
from uvlight.core.scan_hit import ScanHit, create_scan_hit

# A legitimate sequence carries one variation selector. Ideographic variation
# selectors (U+E0100-U+E01EF) only follow Han ideographs. Mongolian free
# variation selectors pick a letter's shape, right after a Mongolian letter;
# they are rejected unless the caller allows Mongolian spelling. Anything else
# hides data.


class AllowLegitimateVariationSelectors(AllowLegitimateCharacters):
    MONGOLIAN = auto()  # Mongolian spelling: a free variation selector after a Mongolian letter


SMUGGLED_VARIATION_SELECTOR_RE = r"\p{Variation_Selector}{2,}|(?<!\p{Han})[\U000E0100-\U000E01EF]|"
NOT_AFTER_A_MONGOLIAN_LETTER_RE = r"(?<![\p{Script=Mongolian}&&\p{L}])"
MONGOLIAN_FREE_VARIATION_SELECTOR_RE = (
    r"[\N{MONGOLIAN FREE VARIATION SELECTOR ONE}-\N{MONGOLIAN FREE VARIATION SELECTOR THREE}"
    r"\N{MONGOLIAN FREE VARIATION SELECTOR FOUR}]"
)


@cache
def variation_selector_re(allow: AllowLegitimateVariationSelectors) -> regex.Pattern[str]:
    pattern = SMUGGLED_VARIATION_SELECTOR_RE
    if AllowLegitimateVariationSelectors.MONGOLIAN in allow:
        pattern += NOT_AFTER_A_MONGOLIAN_LETTER_RE
    return regex.compile(pattern + MONGOLIAN_FREE_VARIATION_SELECTOR_RE, regex.V1)


def scan_for_variation_selector_smuggling(
    text: str, allow: AllowLegitimateVariationSelectors
) -> list[ScanHit]:
    return [
        create_scan_hit(match.start(), text[match.start()])
        for match in variation_selector_re(allow).finditer(text)
    ]
