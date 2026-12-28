from dataclasses import dataclass


@dataclass(frozen=True)
class Segment:
    text: str
    is_safe_to_print: bool


@dataclass(frozen=True)
class Indicator:
    line: int  # from 1
    column: int  # from 1
    codepoint: str
    character_name: str | None  # None when Unicode gives no name, as for ESC
    before: list[Segment]  # the line up to the marked character, 40 characters at most
    marked: Segment  # the character at `line` and `column`
    after: list[Segment]  # the rest of the line, 40 characters at most
    is_cut_at_start: bool = False  # the line has more characters than `before` shows
    is_cut_at_end: bool = False  # the line has more characters than `after` shows


@dataclass(frozen=True)
class AttackPattern:
    name: str
    indicators: list[Indicator]


@dataclass(frozen=True)
class Report:
    attack_patterns: list[AttackPattern]
