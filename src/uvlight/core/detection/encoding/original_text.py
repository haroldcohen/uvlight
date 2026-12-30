from dataclasses import replace

from uvlight.core.detection.encoding.decoded_text import (
    DecodedText,
    find_label_at,
    find_original_index,
)
from uvlight.core.detection.encoding.percent_encoding import (
    PercentDecodedText,
    move_hits_to_original,
)
from uvlight.core.injection_error import InjectionError
from uvlight.core.scan_hit import ScanHit

# The input is percent-decoded first, then its punycode labels are decoded, so
# a hit in the decoded text goes back through both, in reverse order.


def locate_in_original_text(
    error: InjectionError, unescaped: PercentDecodedText, decoded: DecodedText
) -> list[InjectionError]:
    """Point the hits of an error found in `decoded.text` back into the original text.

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
        errors.append(InjectionError(error.error, hits=move_hits_to_original(unescaped, outside)))
    if inside:
        errors.append(
            InjectionError(
                f"{error.error} in a punycode label",
                hits=move_label_hits_to_original(unescaped, inside),
            )
        )
    return errors


def move_label_hits_to_original(
    unescaped: PercentDecodedText, hits: list[ScanHit]
) -> list[ScanHit]:
    """The hits at the start of a label, moved to where the label starts in the original text.

    Each keeps the character it names, which the label hides.
    """
    return [replace(hit, index=unescaped.origins[hit.index]) for hit in hits]
