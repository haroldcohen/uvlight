import unicodedata
from itertools import groupby

import regex

from uvlight.core.injection_error import InjectionError
from uvlight.core.reporting.report import AttackPattern, Indicator, Report, Segment
from uvlight.core.scan_hit import ScanHit

__all__ = ["create_report"]

LINE_BREAK_RE = regex.compile(r"\r?\n")
MAX_CHARACTERS_PER_SIDE = 40


def create_report(text: str, errors: list[InjectionError]) -> Report:
    unsafe_indexes = _find_unsafe_indexes(text, errors)
    return Report(
        attack_patterns=[
            AttackPattern(
                name=error.error,
                indicators=[_create_indicator(text, hit, unsafe_indexes) for hit in error.hits],
            )
            for error in errors
        ]
    )


def _find_unsafe_indexes(text: str, errors: list[InjectionError]) -> set[int]:
    non_ascii_indicators = {
        hit.index for error in errors for hit in error.hits if not text[hit.index].isascii()
    }
    unprintable = {index for index, char in enumerate(text) if not char.isprintable()}
    return non_ascii_indicators | unprintable


def _create_indicator(text: str, hit: ScanHit, unsafe_indexes: set[int]) -> Indicator:
    line_start = text.rfind("\n", 0, hit.index) + 1
    line_break = LINE_BREAK_RE.search(text, hit.index)
    line_end = line_break.start() if line_break else len(text)
    window_start = max(line_start, hit.index - MAX_CHARACTERS_PER_SIDE)
    window_end = min(line_end, hit.index + 1 + MAX_CHARACTERS_PER_SIDE)
    return Indicator(
        line=text.count("\n", 0, hit.index) + 1,
        column=hit.index - line_start + 1,
        codepoint=hit.codepoint,
        character_name=unicodedata.name(hit.char, None),
        before=_split_by_safety(text, range(window_start, hit.index), unsafe_indexes),
        marked=Segment(text[hit.index], is_safe_to_print=hit.index not in unsafe_indexes),
        after=_split_by_safety(text, range(hit.index + 1, window_end), unsafe_indexes),
        is_cut_at_start=line_start < window_start,
        is_cut_at_end=window_end < line_end,
    )


def _split_by_safety(text: str, indexes: range, unsafe_indexes: set[int]) -> list[Segment]:
    return [
        Segment("".join(text[index] for index in group), is_safe_to_print=is_safe)
        for is_safe, group in groupby(indexes, key=lambda index: index not in unsafe_indexes)
    ]
