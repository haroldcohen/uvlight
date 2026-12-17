import regex

from patdown.core.either import Either, Left, Right
from patdown.core.injection_error import InjectionError
from patdown.core.scan_hit import ScanHit

# A legitimate sequence carries one variation selector. Ideographic variation
# selectors (U+E0100-U+E01EF) only follow Han ideographs. Anything else hides data.
SMUGGLED_VARIATION_SELECTOR_RE = regex.compile(
    r"\p{Variation_Selector}{2,}|(?<!\p{Han})[\U000E0100-\U000E01EF]"
)


def scan_for_variation_selector_smuggling(text: str) -> Either[InjectionError, str]:
    match = SMUGGLED_VARIATION_SELECTOR_RE.search(text)
    if match:
        index = match.start()
        char = text[index]
        return Left(
            InjectionError(
                "Variation selector smuggling detected",
                hits=[ScanHit(index=index, char=char, codepoint=f"U+{ord(char):04X}")],
            )
        )
    return Right(value=text)
