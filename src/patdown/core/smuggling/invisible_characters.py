from enum import auto
from functools import cache

import regex

from patdown.core.allow_legitimate_characters import AllowLegitimateCharacters
from patdown.core.either import Either, Left, Right
from patdown.core.injection_error import InjectionError
from patdown.core.scan_hit import ScanHit

# Invisible characters are Unicode's default ignorable code points: they
# render as nothing, so they split keywords and carry hidden data. The
# variation selectors and tag characters are left to their own scanners.
# Joiners have legitimate uses, skipped here (a simpler form of RFC 5892's
# CONTEXTJ rules), and are never allowed next to a Latin letter:
# - ZERO WIDTH JOINER between two emoji, the first one optionally styled
#   (VS16 or skin tone): emoji sequences like the family.
# - ZERO WIDTH JOINER or NON-JOINER after a virama: Indic half forms.
# - ZERO WIDTH NON-JOINER between two Arabic-script letters, diacritics
#   allowed in between: everyday Persian spelling.


class AllowLegitimateInvisibleCharacters(AllowLegitimateCharacters):
    LEADING_BOM = auto()  # a byte order mark at position 0, as some Windows tools write
    MONGOLIAN_VARIATION_SELECTORS = auto()  # Mongolian spelling, see MONGOLIAN_RE


LEADING_BOM_RE = r"\A\N{ZERO WIDTH NO-BREAK SPACE}(*SKIP)(*FAIL)|"

# Mongolian picks a letter's shape with a free variation selector right
# after it, and writes a vowel separator between a letter and a final A or E.
MONGOLIAN_RE = (
    r"(?<=[\p{Script=Mongolian}&&\p{L}])"
    r"[\N{MONGOLIAN FREE VARIATION SELECTOR ONE}-\N{MONGOLIAN FREE VARIATION SELECTOR THREE}"
    r"\N{MONGOLIAN FREE VARIATION SELECTOR FOUR}](*SKIP)(*FAIL)|"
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
    r"|[\p{Default_Ignorable_Code_Point}--["
    r"\N{VARIATION SELECTOR-1}-\N{VARIATION SELECTOR-16}"
    r"\N{VARIATION SELECTOR-17}-\N{VARIATION SELECTOR-256}"
    r"\U000E0000-\U000E007F"  # tag characters
    r"]]"
)


@cache
def invisible_character_re(allow: AllowLegitimateInvisibleCharacters) -> regex.Pattern[str]:
    exceptions = ""
    if AllowLegitimateInvisibleCharacters.LEADING_BOM in allow:
        exceptions += LEADING_BOM_RE
    if AllowLegitimateInvisibleCharacters.MONGOLIAN_VARIATION_SELECTORS in allow:
        exceptions += MONGOLIAN_RE
    return regex.compile(exceptions + INVISIBLE_CHARACTER_RE, regex.V1)


def scan_for_invisible_character_smuggling(
    text: str, allow: AllowLegitimateInvisibleCharacters
) -> Either[InjectionError, str]:
    match = invisible_character_re(allow).search(text)
    if match:
        index = match.start()
        char = text[index]
        return Left(
            InjectionError(
                "Invisible character smuggling detected",
                hits=[ScanHit(index=index, char=char, codepoint=f"U+{ord(char):04X}")],
            )
        )
    return Right(value=text)
