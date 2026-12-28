from patdown.core.report import AttackPattern, Indicator, Report, Segment
from patdown.core.scan_hit import format_codepoint

__all__ = ["present_as_terminal_output"]


def present_as_terminal_output(report: Report) -> str:
    if not report.attack_patterns:
        return "No attack patterns found."
    blocks = [_present_attack_pattern(pattern) for pattern in report.attack_patterns]
    return "\n\n".join(["1 attack pattern, 1 indicator", *blocks])


def _present_attack_pattern(attack_pattern: AttackPattern) -> str:
    indicators = [_present_indicator(indicator) for indicator in attack_pattern.indicators]
    return "\n".join([attack_pattern.name, *indicators])


def _present_indicator(indicator: Indicator) -> str:
    position = f"{indicator.line}:{indicator.column}"
    margin = " " * len(f"  {position}  ")
    before = _present_segments(indicator.before)
    marked = _present_segments([indicator.marked])
    after = _present_segments(indicator.after)
    return "\n".join(
        [
            f"  {position}  {indicator.codepoint}  {indicator.character_name}",
            f"{margin}{before}{marked}{after}",
            f"{margin}{' ' * len(before)}{'^' * len(marked)}",
        ]
    )


def _present_segments(segments: list[Segment]) -> str:
    return "".join(_present_segment(segment) for segment in segments)


def _present_segment(segment: Segment) -> str:
    if segment.is_safe_to_print:
        return segment.text
    return "".join(f"<{format_codepoint(char)}>" for char in segment.text)
