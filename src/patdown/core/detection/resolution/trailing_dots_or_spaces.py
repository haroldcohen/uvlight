from enum import auto

import regex

from patdown.core.detection.allow_legitimate_characters import AllowLegitimateCharacters
from patdown.core.scan_hit import ScanHit, create_scan_hit

# Windows strips the dots and spaces that end a segment: "shell.php." is saved
# as "shell.php", past a check on the extension. The "." and ".." segments are
# spared: they name a folder, and the path traversal check reports "..". Its
# hit names the first trailing dot or space.


class AllowLegitimateTrailingDotsAndSpaces(AllowLegitimateCharacters):
    TRAILING_DOTS_AND_SPACES = auto()  # prose, where a full stop ends a sentence


TRAILING_DOTS_OR_SPACES_RE = regex.compile(
    r"(?<![. ])(?!(?<![^/\\])\.{1,2}(?=[/\\]|$))[. ]+(?=[/\\]|$)"
)


def scan_for_trailing_dots_or_spaces(
    path: str, allow: AllowLegitimateTrailingDotsAndSpaces
) -> list[ScanHit]:
    if AllowLegitimateTrailingDotsAndSpaces.TRAILING_DOTS_AND_SPACES in allow:
        return []
    return [
        create_scan_hit(match.start(), path[match.start()])
        for match in TRAILING_DOTS_OR_SPACES_RE.finditer(path)
    ]
