import regex

from patdown.core.scan_hit import ScanHit, create_scan_hit

# Windows opens a device, not a file, for a segment named after one, in any
# case, even with an extension or spaces after it: "reports/nul.txt" is the
# null device. Its hit names the segment's first character.
RESERVED_DEVICE_NAME_RE = regex.compile(
    r"(?<![^/\\])"
    r"(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$"
    r"|(?:COM|LPT)[0-9\N{SUPERSCRIPT ONE}\N{SUPERSCRIPT TWO}\N{SUPERSCRIPT THREE}])"
    r"(?= *(?:[./\\]|$))",
    regex.IGNORECASE,
)


def scan_for_reserved_device_names(path: str) -> list[ScanHit]:
    return [
        create_scan_hit(match.start(), path[match.start()])
        for match in RESERVED_DEVICE_NAME_RE.finditer(path)
    ]
