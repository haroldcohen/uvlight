import regex

from patdown.core.scan_hit import ScanHit, create_scan_hit

# Windows gives a long name an 8.3 short name, such as "PROGRA~1" for
# "Program Files", and opens the file under either: "WEB~1.CON" can reach
# "web.config" past a check on its name. A segment counts when it has the
# short name shape: characters, a tilde and digits, at most 8 characters
# before the dot, and an extension of at most 3. Its hit names the segment's
# first character.
SHORT_NAME_RE = regex.compile(
    r"(?<![^/\\])(?=[^/\\.]{1,8}(?:[./\\]|$))[^/\\.~]+~[0-9]+(?:\.[^/\\.]{1,3})?(?=[/\\]|$)"
)


def scan_for_short_names(path: str) -> list[ScanHit]:
    return [
        create_scan_hit(match.start(), path[match.start()])
        for match in SHORT_NAME_RE.finditer(path)
    ]
