from dataclasses import dataclass


@dataclass(frozen=True)
class Left[L]:
    value: L


@dataclass(frozen=True)
class Right[R]:
    value: R


type Either[L, R] = Left[L] | Right[R]
