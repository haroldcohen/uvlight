import sys
from argparse import ArgumentParser, Namespace

from patdown.api.validate import validate
from patdown.core.either import Left
from patdown.core.reporting.present_report import present_report
from patdown.core.reporting.presenters.terminal import present_as_terminal_output


def main() -> int:
    """Run the `patdown` command and return its exit code: 0 when clean, 1 on an attack."""
    arguments = _parse_arguments()
    text = _read_text(arguments.text)
    result = validate(text)
    if isinstance(result, Left):
        print(present_report(text, result.value, view=present_as_terminal_output))
        return 1
    print(present_report(text, [], view=present_as_terminal_output))
    return 0


def _parse_arguments() -> Namespace:
    parser = ArgumentParser(prog="patdown")
    commands = parser.add_subparsers(required=True, metavar="command")
    check = commands.add_parser("check", help="report the attacks found in a text")
    check.add_argument("text", help='the text to check, or "-" to read it from standard input')
    return parser.parse_args()


def _read_text(argument: str) -> str:
    if argument == "-":
        # Bytes that are not UTF-8 become lone surrogates, which validate reports.
        return sys.stdin.buffer.read().decode("utf-8", errors="surrogateescape")
    return argument
