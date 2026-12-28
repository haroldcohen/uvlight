import unicodedata

from patdown.core.injection_error import InjectionError
from patdown.core.report import AttackPattern, Indicator, Report
from patdown.core.scan_hit import ScanHit

__all__ = ["create_report"]


def create_report(text: str, errors: list[InjectionError]) -> Report:
    return Report(attack_patterns=[_create_attack_pattern(text, error) for error in errors])


def _create_attack_pattern(text: str, error: InjectionError) -> AttackPattern:
    return AttackPattern(
        name=error.error,
        indicators=[_create_indicator(text, hit) for hit in error.hits],
    )


def _create_indicator(text: str, hit: ScanHit) -> Indicator:
    line_start = text.rfind("\n", 0, hit.index) + 1
    return Indicator(
        line=text.count("\n", 0, hit.index) + 1,
        column=hit.index - line_start + 1,
        codepoint=hit.codepoint,
        character_name=unicodedata.name(hit.char, None),
    )
