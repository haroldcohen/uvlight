"""patdown: detect spoofing, smuggling and path attacks hidden in text."""

from patdown.api.validate import validate
from patdown.core.detection.allow_legitimate_characters import AllowLegitimateCharacters
from patdown.core.detection.resolution.alternate_data_streams import AllowLegitimateColons
from patdown.core.detection.resolution.rooted import AllowLegitimateLeadingSlashes
from patdown.core.detection.resolution.trailing_dots_or_spaces import (
    AllowLegitimateTrailingDotsAndSpaces,
)
from patdown.core.detection.smuggling.invisible_characters import AllowLegitimateInvisibleCharacters
from patdown.core.detection.smuggling.variation_selectors import AllowLegitimateVariationSelectors
from patdown.core.detection.spoofing.fullwidth import AllowLegitimateFullwidthLetters
from patdown.core.detection.spoofing.math_letters import AllowLegitimateMathLetters
from patdown.core.either import Either, Left, Right
from patdown.core.injection_error import InjectionError
from patdown.core.reporting.present_report import ReportView, present_report
from patdown.core.reporting.report import AttackPattern, Indicator, Report, Segment
from patdown.core.scan_hit import ScanHit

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
