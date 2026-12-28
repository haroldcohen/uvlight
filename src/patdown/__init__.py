"""patdown: fast detection of Unicode and text spoofing."""

from patdown.api.create_report import create_report
from patdown.api.present_as_terminal_output import present_as_terminal_output
from patdown.api.present_report import ReportView, present_report
from patdown.api.validate_path import validate_path
from patdown.api.validate_text import validate_text
from patdown.core.allow_legitimate_characters import AllowLegitimateCharacters
from patdown.core.either import Either, Left, Right
from patdown.core.injection_error import InjectionError
from patdown.core.report import AttackPattern, Indicator, Report, Segment
from patdown.core.scan_hit import ScanHit
from patdown.core.text.smuggling.invisible_characters import AllowLegitimateInvisibleCharacters
from patdown.core.text.smuggling.variation_selectors import AllowLegitimateVariationSelectors
from patdown.core.text.spoofing.fullwidth import AllowLegitimateFullwidthLetters
from patdown.core.text.spoofing.math_letters import AllowLegitimateMathLetters

__version__ = "0.1.0"

__all__ = [
    "AllowLegitimateCharacters",
    "AllowLegitimateFullwidthLetters",
    "AllowLegitimateInvisibleCharacters",
    "AllowLegitimateMathLetters",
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
    "validate_path",
    "validate_text",
]
