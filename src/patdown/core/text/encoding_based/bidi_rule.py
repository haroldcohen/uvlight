import unicodedata

# The Bidi Rule (RFC 5893) keeps a label's characters in one visual order, so
# a right-to-left label cannot pull Latin text or digits across its edges and
# show a domain other than the one it names. It binds every label of a domain
# that holds a right-to-left label; only one label is seen here, so it is
# checked when it holds a right-to-left character (R, AL or AN). Such a label
# must start on a right-to-left letter (R or AL), hold no left-to-right letter
# or other class outside RIGHT_TO_LEFT_LABEL_CLASSES, end on a letter or digit
# before any trailing marks, and not mix European and Arabic-Indic digits.
RIGHT_TO_LEFT_CLASSES = frozenset({"R", "AL", "AN"})
RIGHT_TO_LEFT_LETTER_CLASSES = frozenset({"R", "AL"})
RIGHT_TO_LEFT_LABEL_CLASSES = frozenset(
    {"R", "AL", "AN", "EN", "ES", "CS", "ET", "ON", "BN", "NSM"}
)
RIGHT_TO_LEFT_LABEL_END_CLASSES = frozenset({"R", "AL", "EN", "AN"})


def find_bidi_rule_break(label: str) -> str | None:
    """The first character of `label` that breaks the Bidi Rule, if any."""
    classes = [unicodedata.bidirectional(char) for char in label]
    if not RIGHT_TO_LEFT_CLASSES.intersection(classes):
        return None
    if classes[0] == "L":
        return next(
            char for char, kind in zip(label, classes, strict=True) if kind in RIGHT_TO_LEFT_CLASSES
        )
    if classes[0] not in RIGHT_TO_LEFT_LETTER_CLASSES:
        return label[0]
    return find_right_to_left_label_break(label, classes)


def find_right_to_left_label_break(label: str, classes: list[str]) -> str | None:
    """The first character of a label that starts right-to-left breaking the Bidi Rule."""
    outside = next(
        (
            char
            for char, kind in zip(label, classes, strict=True)
            if kind not in RIGHT_TO_LEFT_LABEL_CLASSES
        ),
        None,
    )
    if outside:
        return outside
    last = max(index for index, kind in enumerate(classes) if kind != "NSM")
    if classes[last] not in RIGHT_TO_LEFT_LABEL_END_CLASSES:
        return label[last]
    if "EN" in classes and "AN" in classes:
        return label[max(classes.index("EN"), classes.index("AN"))]
    return None
