from collections.abc import Callable
from dataclasses import dataclass


@dataclass(frozen=True)
class Left[L]:
    value: L

    def bind(self, _: Callable[..., object]) -> Left[L]:
        return self


@dataclass(frozen=True)
class Right[R]:
    value: R

    def bind[L, T](self, f: Callable[[R], Either[L, T]]) -> Either[L, T]:
        return f(self.value)


type Either[L, R] = Left[L] | Right[R]
