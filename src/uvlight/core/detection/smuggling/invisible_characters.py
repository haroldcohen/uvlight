from enum import auto
from functools import cache

import regex

from uvlight.core.detection.allow_legitimate_characters import AllowLegitimateCharacters
from uvlight.core.scan_hit import ScanHit, create_scan_hit

# Invisible characters are Unicode's default ignorable code points, the format
# characters, and the Braille blank, a symbol: they render as nothing, so they
# split keywords and carry hidden data. The prepended concatenation marks are
# format characters with a glyph, like the Arabic number sign, and pass. The
# variation selectors (Mongolian ones included), tag characters and bidi
# controls are left to their own scanners.
# Joiners have legitimate uses, skipped here (a simpler form of RFC 5892's
# CONTEXTJ rules), and are never allowed next to a Latin letter:
# - ZERO WIDTH JOINER between two emoji, the first one optionally styled
#   (VS16 or skin tone): emoji sequences like the family.
# - ZERO WIDTH JOINER or NON-JOINER after a virama: Indic half forms.
# - ZERO WIDTH NON-JOINER between two Arabic-script letters, diacritics
#   allowed in between: everyday Persian spelling.


class AllowLegitimateInvisibleCharacters(AllowLegitimateCharacters):
    LEADING_BOM = auto()  # a byte order mark at position 0, as some Windows tools write
    MONGOLIAN_VOWEL_SEPARATOR = auto()  # Mongolian spelling, see MONGOLIAN_VOWEL_SEPARATOR_RE


LEADING_BOM_RE = r"\A\N{ZERO WIDTH NO-BREAK SPACE}(*SKIP)(*FAIL)|"

# Mongolian writes a vowel separator between a letter and a final A or E.
MONGOLIAN_VOWEL_SEPARATOR_RE = (
    r"(?<=[\p{Script=Mongolian}&&\p{L}])"
    r"\N{MONGOLIAN VOWEL SEPARATOR}(?=[\p{Script=Mongolian}&&\p{L}])(*SKIP)(*FAIL)|"
)

INVISIBLE_CHARACTER_RE = (
    r"(?<=\p{Extended_Pictographic}[\N{VARIATION SELECTOR-16}\p{Emoji_Modifier}]?)"
    r"\N{ZERO WIDTH JOINER}(?=\p{Extended_Pictographic})(*SKIP)(*FAIL)"
    r"|(?<=\p{Canonical_Combining_Class=Virama})"
    r"[\N{ZERO WIDTH NON-JOINER}\N{ZERO WIDTH JOINER}](*SKIP)(*FAIL)"
    r"|(?<=[\p{Script=Arabic}&&\p{L}]\p{Mn}*)"
    r"\N{ZERO WIDTH NON-JOINER}(?=[\p{Script=Arabic}&&\p{L}])(*SKIP)(*FAIL)"
    r"|[\p{Default_Ignorable_Code_Point}\p{Cf}\N{BRAILLE PATTERN BLANK}--["
    r"\p{Prepended_Concatenation_Mark}"
    r"\p{Variation_Selector}"
    r"\p{Bidi_Control}"
    r"\U000E0000-\U000E007F"  # tag characters
    r"]]"
)


@cache
def invisible_character_re(allow: AllowLegitimateInvisibleCharacters) -> regex.Pattern[str]:
    exceptions = ""
    if AllowLegitimateInvisibleCharacters.LEADING_BOM in allow:
        exceptions += LEADING_BOM_RE
    if AllowLegitimateInvisibleCharacters.MONGOLIAN_VOWEL_SEPARATOR in allow:
        exceptions += MONGOLIAN_VOWEL_SEPARATOR_RE
    return regex.compile(exceptions + INVISIBLE_CHARACTER_RE, regex.V1)


def scan_for_invisible_character_smuggling(
    text: str, allow: AllowLegitimateInvisibleCharacters
) -> list[ScanHit]:
    return [
        create_scan_hit(match.start(), text[match.start()])
        for match in invisible_character_re(allow).finditer(text)
    ]
