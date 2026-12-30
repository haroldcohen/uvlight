import regex

from uvlight.core.scan_hit import ScanHit, create_scan_hit

# Control characters (C0, DELETE, C1) have no place in text but tab, line feed
# and carriage return. The rest hide or rewrite what a human sees: a NUL
# truncates the text for some readers, backspaces overwrite it, and ESC or a
# C1 control starts an ANSI sequence that recolours, hides or retitles a
# terminal. LINE SEPARATOR and PARAGRAPH SEPARATOR count too: some readers
# break lines on them and others don't, so one string becomes two log lines.
CONTROL_CHARACTER_RE = regex.compile(
    r"[\p{Cc}\N{LINE SEPARATOR}\N{PARAGRAPH SEPARATOR}--[\t\n\r]]", regex.V1
)


def scan_for_control_character_smuggling(text: str) -> list[ScanHit]:
    return [
        create_scan_hit(match.start(), text[match.start()])
        for match in CONTROL_CHARACTER_RE.finditer(text)
    ]
