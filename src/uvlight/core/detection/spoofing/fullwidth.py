from enum import auto

import regex

from uvlight.core.detection.allow_legitimate_characters import AllowLegitimateCharacters
from uvlight.core.scan_hit import ScanHit, create_scan_hit

# Fullwidth letters and digits are ASCII drawn wide for East Asian typesetting.
# A word written in them reads as the ASCII word, yet slips past a filter that
# matches ASCII. Fullwidth punctuation and the ideographic space are left alone:
# Chinese and Japanese text uses them everywhere.


class AllowLegitimateFullwidthLetters(AllowLegitimateCharacters):
    FULLWIDTH = auto()  # East Asian text that writes Latin letters and digits fullwidth


FULLWIDTH_LETTER_RE = regex.compile(r"[\p{Decomposition_Type=Wide}&&[\p{L}\p{Nd}]]", regex.V1)


def scan_for_fullwidth_homoglyphs(
    text: str, allow: AllowLegitimateFullwidthLetters
) -> list[ScanHit]:
    if AllowLegitimateFullwidthLetters.FULLWIDTH in allow:
        return []
    return [
        create_scan_hit(match.start(), text[match.start()])
        for match in FULLWIDTH_LETTER_RE.finditer(text)
    ]
