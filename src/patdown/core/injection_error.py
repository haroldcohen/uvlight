from dataclasses import dataclass

from patdown.core.scan_hit import ScanHit


@dataclass(frozen=True)
class InjectionError:
    error: str
    hits: list[ScanHit]
