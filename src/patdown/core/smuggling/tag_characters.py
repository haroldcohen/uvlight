import regex

from patdown.core.either import Either, Left, Right
from patdown.core.injection_error import InjectionError
from patdown.core.scan_hit import ScanHit

# Tag characters (U+E0000-U+E007F) are an invisible copy of ASCII. Their only
# legitimate use is the three subdivision flags that exist: black flag, tags
# "gbeng", "gbsct" or "gbwls", cancel tag. Those are skipped. Any other tag
# character hides data, including one inside a made-up flag.
SMUGGLED_TAG_CHARACTER_RE = regex.compile(
    r"\U0001F3F4\U000E0067\U000E0062"  # black flag, "gb"
    r"(?:\U000E0065\U000E006E\U000E0067|\U000E0073\U000E0063\U000E0074|\U000E0077\U000E006C\U000E0073)"
    r"\U000E007F(*SKIP)(*FAIL)"  # "eng" | "sct" | "wls", cancel tag
    r"|[\U000E0000-\U000E007F]"
)


def scan_for_tag_character_smuggling(text: str) -> Either[InjectionError, str]:
    match = SMUGGLED_TAG_CHARACTER_RE.search(text)
    if match:
        index = match.start()
        char = text[index]
        return Left(
            InjectionError(
                "Tag character smuggling detected",
                hits=[ScanHit(index=index, char=char, codepoint=f"U+{ord(char):04X}")],
            )
        )
    return Right(value=text)
