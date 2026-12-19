from dataclasses import replace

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
# hit names the first capital. So is a label that decodes to an invisible
# character: IDNA (RFC 5892) forbids default ignorable characters in a label,
# except the two joiners it allows in context, which the invisible character
# scanner checks. Its hit names the first such character. This keeps every
# character the caller's allow flags can let through out of decoded labels.
PUNYCODE_LABEL_RE = regex.compile(r"(?<![\w-])xn--[a-z0-9-]*", regex.IGNORECASE)
CAPITAL_RE = regex.compile(r"[A-Z]")
FORBIDDEN_IN_A_LABEL_RE = regex.compile(
    r"[\p{Default_Ignorable_Code_Point}--[\N{ZERO WIDTH NON-JOINER}\N{ZERO WIDTH JOINER}]]",
    regex.V1,
)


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
            return punycode_spoofing(index, text[index])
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
        decoded = label[4:].encode().decode("punycode")
    except UnicodeError:
        return punycode_spoofing(index, label[0])
    forbidden = FORBIDDEN_IN_A_LABEL_RE.search(decoded)
    if forbidden:
        return punycode_spoofing(index, forbidden.group())
    return Right(value=decoded)


def locate_in_original_text(error: InjectionError, decoded: DecodedText) -> list[InjectionError]:
    """Point the hits of an error found in the decoded text back into the original text.

    Hits outside every label keep the error's name; hits inside a label are a
    second attack, named "... in a punycode label", each at its label's start.
    """
    outside: list[ScanHit] = []
    inside: list[ScanHit] = []
    for hit in error.hits:
        label = decoded.label_at(hit.index)
        if label:
            inside.append(replace(hit, index=label.original.start))
        else:
            outside.append(replace(hit, index=decoded.original_index(hit.index)))
    errors: list[InjectionError] = []
    if outside:
        errors.append(InjectionError(error.error, hits=outside))
    if inside:
        errors.append(InjectionError(f"{error.error} in a punycode label", hits=inside))
    return errors


def punycode_spoofing(index: int, char: str) -> Left[InjectionError]:
    return Left(
        InjectionError(
            "Punycode spoofing detected",
            hits=[ScanHit.of(index, char)],
        )
    )
