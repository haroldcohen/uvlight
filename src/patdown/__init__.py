"""patdown: fast detection of Unicode and text spoofing."""

from patdown.api.create_report import create_report
from patdown.api.present_as_terminal_output import present_as_terminal_output
from patdown.api.present_report import ReportView, present_report
from patdown.api.validate import validate
from patdown.core.allow_legitimate_characters import AllowLegitimateCharacters
from patdown.core.either import Either, Left, Right
from patdown.core.injection_error import InjectionError
from patdown.core.report import AttackPattern, Indicator, Report, Segment
from patdown.core.resolution.alternate_data_streams import AllowLegitimateColons
from patdown.core.resolution.rooted import AllowLegitimateLeadingSlashes
from patdown.core.resolution.trailing_dots_or_spaces import AllowLegitimateTrailingDotsAndSpaces
from patdown.core.scan_hit import ScanHit
from patdown.core.smuggling.invisible_characters import AllowLegitimateInvisibleCharacters
from patdown.core.smuggling.variation_selectors import AllowLegitimateVariationSelectors
from patdown.core.spoofing.fullwidth import AllowLegitimateFullwidthLetters
from patdown.core.spoofing.math_letters import AllowLegitimateMathLetters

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
    "create_report",
    "present_as_terminal_output",
    "present_report",
    "validate",
]
