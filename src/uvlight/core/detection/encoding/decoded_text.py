from dataclasses import dataclass

from uvlight.core.scan_hit import ScanHit


@dataclass(frozen=True)
class DecodedLabel:
    """An encoded label of the original text, and the text it decodes to."""

    original: range  # where the label sits in the original text
    decoded: range  # where its decoded text sits in DecodedText.text


@dataclass(frozen=True)
class DecodedText:
    """The original text with its encoded labels decoded, for the scanners to read."""

    original: str
    text: str
    labels: tuple[DecodedLabel, ...]
    broken_labels: tuple[ScanHit, ...] = ()  # labels that could not be decoded, left as they are


def find_label_at(decoded: DecodedText, index: int) -> DecodedLabel | None:
    """The label whose decoded text holds `index` of `decoded.text`, if any."""
    return next((label for label in decoded.labels if index in label.decoded), None)


def find_original_index(decoded: DecodedText, index: int) -> int:
    """Where `index` of `decoded.text`, outside every label, sits in the original text."""
    return index + sum(
        len(label.original) - len(label.decoded)
        for label in decoded.labels
        if label.decoded.stop <= index
    )
