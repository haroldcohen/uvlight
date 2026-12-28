import pytest
from hamcrest import assert_that, equal_to

from patdown.api.present_as_terminal_output import present_as_terminal_output
from patdown.core.report import AttackPattern, Indicator, Report, Segment


def test_present_as_terminal_output_should_report_no_attack_patterns_found() -> None:
    output = present_as_terminal_output(Report(attack_patterns=[]))

    assert_that(output, equal_to("No attack patterns found."))


def test_present_as_terminal_output_should_report_an_indicator_under_its_attack_pattern() -> None:
    indicator = Indicator(
        line=1,
        column=3,
        codepoint="U+002E",
        character_name="FULL STOP",
        before=[Segment("a/", is_safe_to_print=True)],
        marked=Segment(".", is_safe_to_print=True),
        after=[Segment("./b", is_safe_to_print=True)],
    )
    report = Report([AttackPattern("Path traversal detected", [indicator])])

    output = present_as_terminal_output(report)

    expected = """\
1 attack pattern, 1 indicator

Path traversal detected
  1:3  U+002E  FULL STOP
       a/../b
         ^"""
    assert_that(output, equal_to(expected))


@pytest.mark.parametrize(
    ("unsafe", "token"),
    [
        pytest.param("\N{CYRILLIC SMALL LETTER A}", "<U+0430>", id="homoglyph"),
        pytest.param("\N{ESCAPE}", "<U+001B>", id="escape"),
        pytest.param("\N{TAG LATIN SMALL LETTER A}", "<U+E0061>", id="five-digits"),
        pytest.param(
            "\N{ZERO WIDTH SPACE}\N{ZERO WIDTH SPACE}", "<U+200B><U+200B>", id="two-in-a-row"
        ),
    ],
)
def test_present_as_terminal_output_should_report_unsafe_characters_as_code_points(
    unsafe: str, token: str
) -> None:
    indicator = Indicator(
        line=1,
        column=1,
        codepoint="U+002E",
        character_name="FULL STOP",
        before=[],
        marked=Segment(".", is_safe_to_print=True),
        after=[Segment("a", is_safe_to_print=True), Segment(unsafe, is_safe_to_print=False)],
    )
    report = Report([AttackPattern("Attack detected", [indicator])])

    output = present_as_terminal_output(report)

    source_line = output.splitlines()[-2].strip()
    assert_that(source_line, equal_to(f".a{token}"))


def test_present_as_terminal_output_should_report_carets_under_the_whole_code_point() -> None:
    indicator = Indicator(
        line=1,
        column=3,
        codepoint="U+202E",
        character_name="RIGHT-TO-LEFT OVERRIDE",
        before=[
            Segment("p", is_safe_to_print=True),
            Segment("\N{CYRILLIC SMALL LETTER A}", is_safe_to_print=False),
        ],
        marked=Segment("\N{RIGHT-TO-LEFT OVERRIDE}", is_safe_to_print=False),
        after=[Segment("y", is_safe_to_print=True)],
    )
    report = Report([AttackPattern("Bidi spoofing detected", [indicator])])

    output = present_as_terminal_output(report)

    expected = """\
       p<U+0430><U+202E>y
                ^^^^^^^^"""
    assert_that("\n".join(output.split("\n")[-2:]), equal_to(expected))
