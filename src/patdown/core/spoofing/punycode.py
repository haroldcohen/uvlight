from collections.abc import Callable

import regex

from patdown.core.either import Either, Left, Right
from patdown.core.injection_error import InjectionError
from patdown.core.scan_hit import ScanHit

# A punycode label ("xn--" then ASCII) is how a domain name carries Unicode
# through DNS. The browser shows the decoded text, so "xn--pypal-4ve" displays
# as "paypal" spelled with a Cyrillic a. Each label is decoded and the decoded
# text is checked like any other text. Hits point at the label's start in the
# original text and name the decoded character. A label that does not decode
# has no honest use, so it is rejected too; its hit names the label's first
# character.
PUNYCODE_LABEL_RE = regex.compile(r"(?<![\w-])xn--[a-z0-9-]*")


def scan_for_punycode_spoofing(
    text: str, check: Callable[[str], Either[InjectionError, str]]
) -> Either[InjectionError, str]:
    for match in PUNYCODE_LABEL_RE.finditer(text):
        index = match.start()
        try:
            decoded = match.group()[4:].encode().decode("punycode")
        except UnicodeError:
            char = text[index]
            return punycode_spoofing(
                ScanHit(index=index, char=char, codepoint=f"U+{ord(char):04X}")
            )
        result = check(decoded)
        if isinstance(result, Left):
            hit = result.value.hits[0]
            return punycode_spoofing(ScanHit(index=index, char=hit.char, codepoint=hit.codepoint))
    return Right(value=text)


def punycode_spoofing(hit: ScanHit) -> Left[InjectionError]:
    return Left(InjectionError("Punycode spoofing detected", hits=[hit]))
