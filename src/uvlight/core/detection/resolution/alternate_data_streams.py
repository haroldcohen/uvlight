from enum import auto

import regex

from uvlight.core.detection.allow_legitimate_characters import AllowLegitimateCharacters
from uvlight.core.scan_hit import ScanHit, create_scan_hit

# On NTFS a colon after a name opens a hidden stream of that file or folder:
# "q1.pdf:evil.exe" and "q1.pdf::$DATA" slip past a check on the extension.
# Every colon counts except the one after a leading drive letter, also behind
# a "\\?\" or "\\.\" device prefix, or after a leading "file": the rooted
# path check reports those. Each hit names a colon.


class AllowLegitimateColons(AllowLegitimateCharacters):
    COLON = auto()  # prose, times and URLs, where a colon opens no stream


ALTERNATE_DATA_STREAM_RE = regex.compile(r"(?<!^(?:[/\\]{2}[?.][/\\])?[a-zA-Z]|^[fF][iI][lL][eE]):")


def scan_for_alternate_data_streams(path: str, allow: AllowLegitimateColons) -> list[ScanHit]:
    if AllowLegitimateColons.COLON in allow:
        return []
    return [
        create_scan_hit(match.start(), path[match.start()])
        for match in ALTERNATE_DATA_STREAM_RE.finditer(path)
    ]
