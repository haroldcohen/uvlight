from uvlight.core.reporting.report import AttackPattern, Indicator, Report, Segment
from uvlight.core.scan_hit import format_codepoint

__all__ = ["present_as_terminal_output"]


def present_as_terminal_output(report: Report) -> str:
    if not report.attack_patterns:
        return "No attack patterns found."
    positions = [
        _present_position(indicator)
        for attack_pattern in report.attack_patterns
        for indicator in attack_pattern.indicators
    ]
    position_width = max(len(position) for position in positions)
    blocks = [
        _present_attack_pattern(attack_pattern, position_width)
        for attack_pattern in report.attack_patterns
    ]
    return "\n\n".join([_present_totals(len(blocks), len(positions)), *blocks])


def _present_totals(attack_patterns: int, indicators: int) -> str:
    if indicators == 1:
        return "1 attack pattern, 1 indicator"
    if attack_patterns == 1:
        return f"1 attack pattern, {indicators} indicators"
    return f"{attack_patterns} attack patterns, {indicators} indicators"


def _present_attack_pattern(attack_pattern: AttackPattern, position_width: int) -> str:
    indicators = [
        _present_indicator(indicator, position_width) for indicator in attack_pattern.indicators
    ]
    return "\n".join([attack_pattern.name, *indicators])


def _present_indicator(indicator: Indicator, position_width: int) -> str:
    position = _present_position(indicator).ljust(position_width)
    margin = " " * len(f"  {position}  ")
    before = _present_line_start(indicator)
    marked = _present_segments([indicator.marked])
    after = _present_line_end(indicator)
    return "\n".join(
        [
            f"  {position}  {_present_character(indicator)}",
            f"{margin}{before}{marked}{after}",
            f"{margin}{' ' * len(before)}{'^' * len(marked)}",
        ]
    )


def _present_position(indicator: Indicator) -> str:
    return f"{indicator.line}:{indicator.column}"


def _present_character(indicator: Indicator) -> str:
    if indicator.character_name is None:
        return indicator.codepoint
    return f"{indicator.codepoint}  {indicator.character_name}"


def _present_line_start(indicator: Indicator) -> str:
    if indicator.is_cut_at_start:
        return f"\N{HORIZONTAL ELLIPSIS}{_present_segments(indicator.before)}"
    return _present_segments(indicator.before)


def _present_line_end(indicator: Indicator) -> str:
    if indicator.is_cut_at_end:
        return f"{_present_segments(indicator.after)}\N{HORIZONTAL ELLIPSIS}"
    return _present_segments(indicator.after)


def _present_segments(segments: list[Segment]) -> str:
    return "".join(_present_segment(segment) for segment in segments)


def _present_segment(segment: Segment) -> str:
    if segment.is_safe_to_print:
        return segment.text
    return "".join(f"<{format_codepoint(char)}>" for char in segment.text)
