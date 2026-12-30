import regex

from uvlight.core.scan_hit import ScanHit, create_scan_hit

# These letters become ASCII once NFKC or casefolding runs: "secret" spelled
# with a long s turns into "secret", so the word slips past a filter that
# matches it, then compares equal after folding. Only rare forms are here: the
# long s, the Kelvin sign, the Latin ligatures, and circled and squared
# letters. Forms that honest text uses, such as the trade mark sign,
# superscript digits, circled digits and the German sharp s, are left alone.
ASCII_FOLDING_HOMOGLYPH_RE = regex.compile(
    r"[\N{LATIN SMALL LETTER LONG S}\N{KELVIN SIGN}"
    r"\N{LATIN SMALL LIGATURE FF}-\N{LATIN SMALL LIGATURE ST}"
    r"\N{CIRCLED LATIN CAPITAL LETTER A}-\N{CIRCLED LATIN SMALL LETTER Z}"
    r"\N{SQUARED LATIN CAPITAL LETTER A}-\N{SQUARED LATIN CAPITAL LETTER Z}]"
)


def scan_for_ascii_folding_homoglyphs(text: str) -> list[ScanHit]:
    return [
        create_scan_hit(match.start(), text[match.start()])
        for match in ASCII_FOLDING_HOMOGLYPH_RE.finditer(text)
    ]
