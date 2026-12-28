from collections.abc import Iterable
from dataclasses import dataclass

import regex

from patdown.core.scan_hit import ScanHit, create_scan_hit

# A server or a library may percent-decode an input after it was checked, so
# "%2e%2e%2f" climbs to the parent folder like "../". The text is decoded
# again and again until nothing changes, so that a double encoded "%252e"
# decodes too, and the scanners read the result. A run of escapes that is not
# valid UTF-8 has no honest use: overlong forms such as "%c0%ae" are how old
# decoders were tricked into a ".". It is reported as malformed and left as it
# is. A "%" without two hex digits after it is not an escape and stays as it is.
PERCENT_ESCAPES_RE = regex.compile(r"(?:%[0-9A-Fa-f]{2})+")


@dataclass(frozen=True)
class PercentDecodedText:
    """The original text with its percent escapes decoded, for the scanners to read."""

    original: str
    text: str
    origins: tuple[int, ...]  # for each character of `text`, its index in `original`
    malformed: tuple[ScanHit, ...]  # runs of escapes that are not UTF-8, left as they are


def move_hits_to_original(decoded: PercentDecodedText, hits: Iterable[ScanHit]) -> list[ScanHit]:
    """The hits found in `decoded.text`, moved to the `decoded.original` characters they come from.

    A hit inside a decoded run lands on the run's first "%"; hits that land
    on the same character count once.
    """
    origins = (decoded.origins[hit.index] for hit in hits)
    return list(dict.fromkeys(create_scan_hit(index, decoded.original[index]) for index in origins))


def decode_percent_encoding(text: str) -> PercentDecodedText:
    decoded = PercentDecodedText(
        original=text, text=text, origins=tuple(range(len(text))), malformed=()
    )
    while True:
        unescaped, origins, malformed = decode_escapes_once(decoded.text)
        decoded_again = PercentDecodedText(
            original=text,
            text=unescaped,
            origins=tuple(decoded.origins[index] for index in origins),
            malformed=tuple(
                dict.fromkeys(decoded.malformed + tuple(move_hits_to_original(decoded, malformed)))
            ),
        )
        if unescaped == decoded.text:
            return decoded_again
        decoded = decoded_again


def decode_escapes_once(text: str) -> tuple[str, list[int], list[ScanHit]]:
    """Decode every run of escapes in `text` once.

    Returns the decoded text, for each of its characters the index in `text`
    it comes from, and a hit on the first "%" of each run that is not UTF-8.
    """
    parts: list[str] = []
    origins: list[int] = []
    malformed: list[ScanHit] = []
    end = 0
    for match in PERCENT_ESCAPES_RE.finditer(text):
        parts.append(text[end : match.start()])
        origins.extend(range(end, match.start()))
        try:
            decoded = bytes.fromhex(match.group().replace("%", "")).decode("utf-8")
        except UnicodeDecodeError:
            malformed.append(create_scan_hit(match.start(), "%"))
            parts.append(match.group())
            origins.extend(range(match.start(), match.end()))
        else:
            parts.append(decoded)
            origins.extend([match.start()] * len(decoded))
        end = match.end()
    parts.append(text[end:])
    origins.extend(range(end, len(text)))
    return "".join(parts), origins, malformed
