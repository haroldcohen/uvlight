"""uvlight: detect spoofing, smuggling and path attacks hidden in text."""

from uvlight.api.validate import validate
from uvlight.core.detection.allow_legitimate_characters import AllowLegitimateCharacters
from uvlight.core.detection.resolution.alternate_data_streams import AllowLegitimateColons
from uvlight.core.detection.resolution.rooted import AllowLegitimateLeadingSlashes
from uvlight.core.detection.resolution.trailing_dots_or_spaces import (
    AllowLegitimateTrailingDotsAndSpaces,
)
from uvlight.core.detection.smuggling.invisible_characters import AllowLegitimateInvisibleCharacters
from uvlight.core.detection.smuggling.variation_selectors import AllowLegitimateVariationSelectors
from uvlight.core.detection.spoofing.fullwidth import AllowLegitimateFullwidthLetters
from uvlight.core.detection.spoofing.math_letters import AllowLegitimateMathLetters
from uvlight.core.either import Either, Left, Right
from uvlight.core.injection_error import InjectionError
from uvlight.core.reporting.present_report import ReportView, present_report
from uvlight.core.reporting.report import AttackPattern, Indicator, Report, Segment
from uvlight.core.scan_hit import ScanHit

__version__ = "0.1.0"

__all__ = [
    "AllowLegitimateCharacters",
    "AllowLegitimateColons",
    "AllowLegitimateFullwidthLetters",
    "AllowLegitimateInvisibleCharacters",
    "AllowLegitimateLeadingSlashes",
    "AllowLegitimateMathLetters",
    "AllowLegitimateTrailingDotsAndSpaces",
    "AllowLegitimateVariationSelectors",
    "AttackPattern",
    "Either",
    "Indicator",
    "InjectionError",
    "Left",
    "Report",
    "ReportView",
    "Right",
    "ScanHit",
    "Segment",
    "__version__",
    "present_report",
    "validate",
]
