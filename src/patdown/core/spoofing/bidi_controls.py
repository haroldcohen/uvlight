import regex

from patdown.core.either import Either, Left, Right
from patdown.core.injection_error import InjectionError
from patdown.core.scan_hit import ScanHit

# Bidi controls change the order text is displayed in, not the order it is
# read in, so a human and a machine see two different texts ("Trojan Source",
# CVE-2021-42574). Rejected: the 3 marks (ALM, LRM, RLM), which reorder digits
# and punctuation and split words invisibly, and the 9 explicit controls
# (embeddings, overrides, isolates and their pops). Right-to-left letters
# themselves are accepted.
BIDI_CONTROL_RE = regex.compile(r"[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]")


def scan_for_bidi_spoofing(text: str) -> Either[InjectionError, str]:
    match = BIDI_CONTROL_RE.search(text)
    if match:
        index = match.start()
        char = text[index]
        return Left(
            InjectionError(
                "Bidi spoofing detected",
                hits=[ScanHit(index=index, char=char, codepoint=f"U+{ord(char):04X}")],
            )
        )
    return Right(value=text)
