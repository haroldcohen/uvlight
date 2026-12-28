import regex

from patdown.core.scan_hit import ScanHit, create_scan_hit

# A ".." segment climbs to the parent folder, so a path joined under a base
# folder can leave it. Slash and backslash both separate segments: a path
# can reach Windows. Tomcat reads "..;" as ".." with a path parameter, so a
# ";" can end the segment too. Its hit names the first dot.
PARENT_SEGMENT_RE = regex.compile(r"(?<![^/\\])\.\.(?=[/\\;]|$)")


def scan_for_path_traversal(path: str) -> list[ScanHit]:
    return [
        create_scan_hit(match.start(), path[match.start()])
        for match in PARENT_SEGMENT_RE.finditer(path)
    ]
