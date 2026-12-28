from dataclasses import dataclass


@dataclass(frozen=True)
class Indicator:
    line: int  # from 1
    column: int  # from 1


@dataclass(frozen=True)
class AttackPattern:
    name: str
    indicators: list[Indicator]


@dataclass(frozen=True)
class Report:
    attack_patterns: list[AttackPattern]
