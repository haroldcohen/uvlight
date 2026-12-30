import sys
from argparse import ArgumentParser, Namespace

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
from uvlight.core.either import Left
from uvlight.core.reporting.present_report import present_report
from uvlight.core.reporting.presenters.terminal import present_as_terminal_output

ALLOWING_FLAGS: dict[str, AllowLegitimateCharacters] = {
    "colons": AllowLegitimateColons.COLON,
    "fullwidth-letters": AllowLegitimateFullwidthLetters.FULLWIDTH,
    "leading-bom": AllowLegitimateInvisibleCharacters.LEADING_BOM,
    "leading-slash": AllowLegitimateLeadingSlashes.LEADING_SLASH,
    "math-letters": AllowLegitimateMathLetters.MATH,
    "mongolian-variation-selectors": AllowLegitimateVariationSelectors.MONGOLIAN,
    "mongolian-vowel-separator": AllowLegitimateInvisibleCharacters.MONGOLIAN_VOWEL_SEPARATOR,
    "trailing-dots-and-spaces": AllowLegitimateTrailingDotsAndSpaces.TRAILING_DOTS_AND_SPACES,
}


def main() -> int:
    """Run the `uvlight` command and return its exit code: 0 when clean, 1 on an attack."""
    arguments = _parse_arguments()
    text = _read_text(arguments.text)
    result = validate(text, allow=[ALLOWING_FLAGS[name] for name in arguments.allow])
    if isinstance(result, Left):
        print(present_report(text, result.value, view=present_as_terminal_output))
        return 1
    print(present_report(text, [], view=present_as_terminal_output))
    return 0


def _parse_arguments() -> Namespace:
    parser = ArgumentParser(prog="uvlight")
    commands = parser.add_subparsers(required=True, metavar="command")
    reveal = commands.add_parser("reveal", help="report the attacks found in a text")
    reveal.add_argument("text", help='the text to check, or "-" to read it from standard input')
    reveal.add_argument(
        "--allow",
        action="append",
        choices=ALLOWING_FLAGS,
        default=[],
        metavar="NAME",
        help=f"characters to allow, repeatable: {', '.join(ALLOWING_FLAGS)}",
    )
    return parser.parse_args()


def _read_text(argument: str) -> str:
    if argument == "-":
        # Bytes that are not UTF-8 become lone surrogates, which validate reports.
        return sys.stdin.buffer.read().decode("utf-8", errors="surrogateescape")
    return argument
