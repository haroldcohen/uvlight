from collections.abc import Callable

import regex

from patdown.core.either import Either, Left, Right
from patdown.core.injection_error import InjectionError
from patdown.core.scan_hit import ScanHit

# A punycode label ("xn--" then ASCII) is how a domain name carries Unicode
# through DNS. The browser shows the decoded text, so "xn--pypal-4ve" displays
# as "paypal" spelled with a Cyrillic a. Each label is decoded and the decoded
# text is checked like any other text. Hits point at the label's start in the
# original text and name the decoded character; the message names the attack
# found in the label ("Bidi spoofing detected in a punycode label"). A label
# that does not decode has no honest use, so it is rejected too; its hit names
# the label's first character. So is a label with a capital letter: browsers and DNS ignore case,
# but IDNA lowercases a domain before encoding it, so capitals mean someone
# wrote the label by hand to slip past a filter. Its hit names the first capital.
PUNYCODE_LABEL_RE = regex.compile(r"(?<![\w-])xn--[a-z0-9-]*", regex.IGNORECASE)
CAPITAL_RE = regex.compile(r"[A-Z]")


def scan_for_punycode_spoofing(
    text: str, check: Callable[[str], Either[InjectionError, str]]
) -> Either[InjectionError, str]:
    for match in PUNYCODE_LABEL_RE.finditer(text):
        index = match.start()
        capital = CAPITAL_RE.search(match.group())
        if capital:
            char = capital.group()
            return punycode_spoofing(
                ScanHit(index=index, char=char, codepoint=f"U+{ord(char):04X}")
            )
        try:
            decoded = match.group()[4:].encode().decode("punycode")
        except UnicodeError:
            char = text[index]
            return punycode_spoofing(
                ScanHit(index=index, char=char, codepoint=f"U+{ord(char):04X}")
            )
        result = check(decoded)
        if isinstance(result, Left):
            error = result.value
            hit = error.hits[0]
            return Left(
                InjectionError(
                    f"{error.error} in a punycode label",
                    hits=[ScanHit(index=index, char=hit.char, codepoint=hit.codepoint)],
                )
            )
    return Right(value=text)


def punycode_spoofing(hit: ScanHit) -> Left[InjectionError]:
    return Left(InjectionError("Punycode spoofing detected", hits=[hit]))
