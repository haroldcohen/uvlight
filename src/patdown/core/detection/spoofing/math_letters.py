from enum import auto

import regex

from patdown.core.detection.allow_legitimate_characters import AllowLegitimateCharacters
from patdown.core.scan_hit import ScanHit, create_scan_hit

# Math letters and digits are letters drawn in a font: bold, italic, script,
# double-struck, monospace. A word written in them reads as the plain word, yet
# slips past a filter that matches plain letters. Math symbols such as nabla
# are left alone: only letters and digits spell words.


class AllowLegitimateMathLetters(AllowLegitimateCharacters):
    MATH = auto()  # mathematical text that writes letters in a font, such as a double-struck R


MATH_LETTER_RE = regex.compile(r"[\p{Decomposition_Type=Font}&&[\p{L}\p{Nd}]]", regex.V1)


def scan_for_math_letter_homoglyphs(text: str, allow: AllowLegitimateMathLetters) -> list[ScanHit]:
    if AllowLegitimateMathLetters.MATH in allow:
        return []
    return [
        create_scan_hit(match.start(), text[match.start()])
        for match in MATH_LETTER_RE.finditer(text)
    ]
