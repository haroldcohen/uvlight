import regex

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
INVISIBLE_CHARACTER_RE = regex.compile(
    r"(?V1)"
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


def scan_invisible_characters(text: str) -> Either[InjectionError, str]:
    match = INVISIBLE_CHARACTER_RE.search(text)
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
