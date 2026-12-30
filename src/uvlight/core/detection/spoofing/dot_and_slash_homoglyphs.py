import regex

from uvlight.core.scan_hit import ScanHit, create_scan_hit

# NFKC folds these into a real ".", "..", "/" or "\": a path that passes a
# check for ".." can climb to the parent folder once a later step normalizes
# it. Lookalikes NFKC leaves alone, like the fraction slash, are not here.
DOT_AND_SLASH_HOMOGLYPH_RE = regex.compile(
    r"[\N{FULLWIDTH FULL STOP}\N{SMALL FULL STOP}\N{ONE DOT LEADER}"
    r"\N{TWO DOT LEADER}\N{PRESENTATION FORM FOR VERTICAL TWO DOT LEADER}"
    r"\N{FULLWIDTH SOLIDUS}\N{FULLWIDTH REVERSE SOLIDUS}\N{SMALL REVERSE SOLIDUS}]"
)


def scan_for_dot_and_slash_homoglyphs(path: str) -> list[ScanHit]:
    return [
        create_scan_hit(match.start(), path[match.start()])
        for match in DOT_AND_SLASH_HOMOGLYPH_RE.finditer(path)
    ]
