from dataclasses import dataclass


@dataclass(frozen=True)
class InjectionError:
    error: str
