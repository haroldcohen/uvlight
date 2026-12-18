from dataclasses import dataclass


@dataclass(frozen=True)
class DecodedLabel:
    """An encoded label of the caller's text, and the text it decodes to."""

    original: range  # where the label sits in the caller's text
    decoded: range  # where its decoded text sits in DecodedText.text


@dataclass(frozen=True)
class DecodedText:
    """The caller's text with its encoded labels decoded, for the scanners to read."""

    original: str
    text: str
    labels: tuple[DecodedLabel, ...]

    def label_at(self, index: int) -> DecodedLabel | None:
        """The label whose decoded text holds `index` of `text`, if any."""
        return next((label for label in self.labels if index in label.decoded), None)

    def original_index(self, index: int) -> int:
        """Where `index` of `text` sits in the caller's text; inside a label, the label's start."""
        label = self.label_at(index)
        if label:
            return label.original.start
        return index + sum(
            len(label.original) - len(label.decoded)
            for label in self.labels
            if label.decoded.stop <= index
        )
