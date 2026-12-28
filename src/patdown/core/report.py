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
    before: list[Segment]  # the line up to the marked character
    marked: Segment  # the character at `line` and `column`
    after: list[Segment]  # the rest of the line


@dataclass(frozen=True)
class AttackPattern:
    name: str
    indicators: list[Indicator]


@dataclass(frozen=True)
class Report:
    attack_patterns: list[AttackPattern]
