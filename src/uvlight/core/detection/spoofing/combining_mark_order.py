import unicodedata

import regex

from uvlight.core.scan_hit import ScanHit, create_scan_hit

# Combining marks of different classes render the same in any order, but NFC
# sorts them by class. So "e" + acute + dot below looks like "e" + dot below +
# acute and differs in bytes: a filter comparing NFC text misses one of them.
# A mark is misordered when its class is lower than the mark before it.
# Vocalized Hebrew and Arabic are typed out of order every day (dagesh before
# a vowel, shadda before fatha), so marks on a Hebrew or Arabic letter pass.
HEBREW_OR_ARABIC_LETTER_RE = regex.compile(r"[\p{Script=Hebrew}\p{Script=Arabic}]")


def scan_for_misordered_combining_marks(text: str) -> list[ScanHit]:
    hits: list[ScanHit] = []
    base = ""
    previous_class = 0
    for index, char in enumerate(text):
        mark_class = unicodedata.combining(char)
        if mark_class == 0:
            base = char
        elif mark_class < previous_class and not HEBREW_OR_ARABIC_LETTER_RE.match(base):
            hits.append(create_scan_hit(index, char))
        previous_class = mark_class
    return hits
