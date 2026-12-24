from dataclasses import replace

import regex

from patdown.core.decoded_text import (
    DecodedLabel,
    DecodedText,
    find_label_at,
    find_original_index,
)
from patdown.core.either import Either, Left, Right
from patdown.core.injection_error import InjectionError
from patdown.core.scan_hit import ScanHit, create_scan_hit
from patdown.core.text.encoding_based.bidi_rule import find_bidi_rule_break

# A punycode label ("xn--" then ASCII) is how a domain name carries Unicode
# through DNS. The browser shows the decoded text, so "xn--pypal-4ve" displays
# as "paypal" spelled with a Cyrillic a. Each label is decoded, again and again
# while the decoded text holds labels, so that the scanners read what the label
# hides. A label that does not decode has no honest use, so it is reported as
# broken, left as it is, and decoding goes on with the rest of the text; its
# hit names the label's first character. So is a label with a capital letter:
# browsers and DNS ignore case, but IDNA lowercases a domain before encoding it,
# so capitals mean someone wrote the label by hand to slip past a filter. Its
# hit names the first capital. So is a label that decodes to an invisible
# character, a fullwidth form, a font variant such as a math letter, or a
# deviation character: IDNA (RFC 5892) forbids default ignorable characters in
# a label (the two joiners only outside their context) and every character NFKC
# changes. The deviation characters (sharp s, final sigma, and the two joiners
# even in context) make one label name two domains: a transitional resolver
# (UTS #46) maps the sharp s to "ss" and the final sigma to a sigma, and drops
# the joiners. Its hit names the first such character. So is a right-to-left
# label that breaks the Bidi Rule, see bidi_rule.py; its hit names the first
# character that breaks it.
# This keeps every character the caller's allow flags can let through out of
# decoded labels.
PUNYCODE_LABEL_RE = regex.compile(r"(?<![\w-])[xX][nN]--[a-zA-Z0-9-]*")
CAPITAL_RE = regex.compile(r"[A-Z]")
FORBIDDEN_IN_A_LABEL_RE = regex.compile(
    r"[\p{Default_Ignorable_Code_Point}\p{Decomposition_Type=Wide}\p{Decomposition_Type=Font}"
    r"\N{LATIN SMALL LETTER SHARP S}\N{GREEK SMALL LETTER FINAL SIGMA}]",
    regex.V1,
)


def decode_punycode(text: str) -> DecodedText:
    parts: list[str] = []
    labels: list[DecodedLabel] = []
    broken_labels: list[ScanHit] = []
    end = 0
    for match in PUNYCODE_LABEL_RE.finditer(text):
        index = match.start()
        decoded = decode_label(match.group(), index)
        if isinstance(decoded, Left):
            broken_labels.append(decoded.value)
            continue
        inner = decode_punycode(decoded.value)
        if inner.broken_labels:
            broken_labels.append(create_scan_hit(index, text[index]))
            continue
        parts.append(text[end:index])
        start = sum(map(len, parts))
        parts.append(inner.text)
        labels.append(
            DecodedLabel(
                original=range(index, match.end()),
                decoded=range(start, start + len(inner.text)),
            )
        )
        end = match.end()
    parts.append(text[end:])
    return DecodedText(
        original=text,
        text="".join(parts),
        labels=tuple(labels),
        broken_labels=tuple(broken_labels),
    )


def decode_label(label: str, index: int) -> Either[ScanHit, str]:
    capital = CAPITAL_RE.search(label)
    if capital:
        return Left(value=create_scan_hit(index, capital.group()))
    try:
        decoded = label[4:].encode().decode("punycode")
    except UnicodeError:
        return Left(value=create_scan_hit(index, label[0]))
    forbidden = FORBIDDEN_IN_A_LABEL_RE.search(decoded)
    if forbidden:
        return Left(value=create_scan_hit(index, forbidden.group()))
    bidi_rule_break = find_bidi_rule_break(decoded)
    if bidi_rule_break:
        return Left(value=create_scan_hit(index, bidi_rule_break))
    return Right(value=decoded)


def locate_in_original_text(error: InjectionError, decoded: DecodedText) -> list[InjectionError]:
    """Point the hits of an error found in the decoded text back into the original text.

    Hits outside every label keep the error's name; hits inside a label are a
    second attack, named "... in a punycode label", each at its label's start.
    """
    outside: list[ScanHit] = []
    inside: list[ScanHit] = []
    for hit in error.hits:
        label = find_label_at(decoded, hit.index)
        if label:
            inside.append(replace(hit, index=label.original.start))
        else:
            outside.append(replace(hit, index=find_original_index(decoded, hit.index)))
    errors: list[InjectionError] = []
    if outside:
        errors.append(InjectionError(error.error, hits=outside))
    if inside:
        errors.append(InjectionError(f"{error.error} in a punycode label", hits=inside))
    return errors
