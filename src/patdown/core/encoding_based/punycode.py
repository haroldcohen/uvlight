import regex

from patdown.core.decoded_text import DecodedLabel, DecodedText
from patdown.core.either import Either, Left, Right
from patdown.core.injection_error import InjectionError
from patdown.core.scan_hit import ScanHit

# A punycode label ("xn--" then ASCII) is how a domain name carries Unicode
# through DNS. The browser shows the decoded text, so "xn--pypal-4ve" displays
# as "paypal" spelled with a Cyrillic a. Each label is decoded, again and again
# while the decoded text holds labels, so that the scanners read what the label
# hides. A label that does not decode has no honest use, so it is rejected; its
# hit names the label's first character. So is a label with a capital letter:
# browsers and DNS ignore case, but IDNA lowercases a domain before encoding it,
# so capitals mean someone wrote the label by hand to slip past a filter. Its
# hit names the first capital.
PUNYCODE_LABEL_RE = regex.compile(r"(?<![\w-])xn--[a-z0-9-]*", regex.IGNORECASE)
CAPITAL_RE = regex.compile(r"[A-Z]")
IN_A_PUNYCODE_LABEL = " in a punycode label"


def decode_punycode(text: str) -> Either[InjectionError, DecodedText]:
    parts: list[str] = []
    labels: list[DecodedLabel] = []
    end = 0
    for match in PUNYCODE_LABEL_RE.finditer(text):
        index = match.start()
        decoded = decode_label(match.group(), index)
        if isinstance(decoded, Left):
            return decoded
        inner = decode_punycode(decoded.value)
        if isinstance(inner, Left):
            error = inner.value
            return Left(
                InjectionError(
                    error.error + IN_A_PUNYCODE_LABEL,
                    hits=[
                        ScanHit(index=index, char=hit.char, codepoint=hit.codepoint)
                        for hit in error.hits
                    ],
                )
            )
        parts.append(text[end:index])
        start = sum(map(len, parts))
        parts.append(inner.value.text)
        labels.append(
            DecodedLabel(
                original=range(index, match.end()),
                decoded=range(start, start + len(inner.value.text)),
            )
        )
        end = match.end()
    parts.append(text[end:])
    return Right(value=DecodedText(original=text, text="".join(parts), labels=tuple(labels)))


def decode_label(label: str, index: int) -> Either[InjectionError, str]:
    capital = CAPITAL_RE.search(label)
    if capital:
        return punycode_spoofing(index, capital.group())
    try:
        return Right(value=label[4:].encode().decode("punycode"))
    except UnicodeError:
        return punycode_spoofing(index, label[0])


def punycode_spoofing(index: int, char: str) -> Left[InjectionError]:
    return Left(
        InjectionError(
            "Punycode spoofing detected",
            hits=[ScanHit(index=index, char=char, codepoint=f"U+{ord(char):04X}")],
        )
    )
