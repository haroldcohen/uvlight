from collections.abc import Callable
from dataclasses import dataclass


@dataclass(frozen=True)
class Left[L]:
    value: L

    def map(self, _: Callable[..., object]) -> Left[L]:
        return self

    def bind(self, _: Callable[..., object]) -> Left[L]:
        return self

    def fold[T](self, on_left: Callable[[L], T], _: Callable[..., object]) -> T:
        return on_left(self.value)


@dataclass(frozen=True)
class Right[R]:
    value: R

    def map[T](self, f: Callable[[R], T]) -> Right[T]:
        return Right(f(self.value))

    def bind[L, T](self, f: Callable[[R], Either[L, T]]) -> Either[L, T]:
        return f(self.value)

    def fold[T](self, _: Callable[..., object], on_right: Callable[[R], T]) -> T:
        return on_right(self.value)


type Either[L, R] = Left[L] | Right[R]
