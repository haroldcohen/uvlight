from enum import auto

import regex

from patdown.core.detection.allow_legitimate_characters import AllowLegitimateCharacters
from patdown.core.scan_hit import ScanHit, create_scan_hit

# A rooted path ignores the base folder it is joined under: os.path.join
# drops the base. A leading slash or backslash roots it, which covers UNC
# and Windows device paths. A drive letter roots it on Windows, even
# without a slash after the colon. A leading "~" reaches a home folder once
# expanded. A "file:" URL reaches any file once opened. Its hit names the
# first character.


class AllowLegitimateLeadingSlashes(AllowLegitimateCharacters):
    LEADING_SLASH = auto()  # slash commands and POSIX absolute paths, not UNC paths


ROOTED_PATH_RE = regex.compile(r"[/\\~]|[a-zA-Z]:|[fF][iI][lL][eE]:")
SINGLE_LEADING_SLASH_RE = regex.compile(r"/(?![/\\])")


def scan_for_rooted_path(path: str, allow: AllowLegitimateLeadingSlashes) -> list[ScanHit]:
    if AllowLegitimateLeadingSlashes.LEADING_SLASH in allow and SINGLE_LEADING_SLASH_RE.match(path):
        return []
    if ROOTED_PATH_RE.match(path):
        return [create_scan_hit(0, path[0])]
    return []
