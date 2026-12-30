import pytest
from hamcrest import assert_that, equal_to

from uvlight import InjectionError
from uvlight.core.reporting.create_report import create_report
from uvlight.core.reporting.presenters.terminal import present_as_terminal_output
from uvlight.core.reporting.report import AttackPattern, Indicator, Report, Segment
from uvlight.core.scan_hit import create_scan_hit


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


@pytest.mark.parametrize(
    ("indicators_per_pattern", "totals"),
    [
        pytest.param([1], "1 attack pattern, 1 indicator", id="one-and-one"),
        pytest.param([3], "1 attack pattern, 3 indicators", id="one-and-several"),
        pytest.param([1, 2], "2 attack patterns, 3 indicators", id="several-and-several"),
    ],
)
def test_present_as_terminal_output_should_report_the_totals(
    indicators_per_pattern: list[int], totals: str
) -> None:
    indicator = Indicator(
        line=1,
        column=1,
        codepoint="U+002E",
        character_name="FULL STOP",
        before=[],
        marked=Segment(".", is_safe_to_print=True),
        after=[],
    )
    report = Report(
        [AttackPattern("Attack detected", [indicator] * count) for count in indicators_per_pattern]
    )

    output = present_as_terminal_output(report)

    assert_that(output.splitlines()[0], equal_to(totals))


def test_present_as_terminal_output_should_report_a_nameless_character_by_code_point() -> None:
    indicator = Indicator(
        line=1,
        column=1,
        codepoint="U+001B",
        character_name=None,
        before=[],
        marked=Segment("\N{ESCAPE}", is_safe_to_print=False),
        after=[],
    )
    report = Report([AttackPattern("Control character smuggling detected", [indicator])])

    output = present_as_terminal_output(report)

    assert_that(output.splitlines()[3], equal_to("  1:1  U+001B"))


def test_present_as_terminal_output_should_report_code_points_in_one_column() -> None:
    text = "Pay p\N{CYRILLIC SMALL LETTER A}ypal now\N{RIGHT-TO-LEFT OVERRIDE}"
    errors = [
        InjectionError("Cyrillic homoglyphs detected", hits=[create_scan_hit(5, text[5])]),
        InjectionError("Bidi spoofing detected", hits=[create_scan_hit(14, text[14])]),
    ]

    output = present_as_terminal_output(create_report(text, errors))

    expected = """\
2 attack patterns, 2 indicators

Cyrillic homoglyphs detected
  1:6   U+0430  CYRILLIC SMALL LETTER A
        Pay p<U+0430>ypal now<U+202E>
             ^^^^^^^^

Bidi spoofing detected
  1:15  U+202E  RIGHT-TO-LEFT OVERRIDE
        Pay p<U+0430>ypal now<U+202E>
                             ^^^^^^^^"""
    assert_that(output, equal_to(expected))


@pytest.mark.parametrize(
    ("is_cut_at_start", "is_cut_at_end", "expected"),
    [
        pytest.param(
            True,
            False,
            ["       \N{HORIZONTAL ELLIPSIS}ab.cd", "          ^"],
            id="cut-at-the-start",
        ),
        pytest.param(
            False,
            True,
            ["       ab.cd\N{HORIZONTAL ELLIPSIS}", "         ^"],
            id="cut-at-the-end",
        ),
    ],
)
def test_present_as_terminal_output_should_report_a_cut_line_with_an_ellipsis(
    is_cut_at_start: bool, is_cut_at_end: bool, expected: list[str]
) -> None:
    indicator = Indicator(
        line=1,
        column=3,
        codepoint="U+002E",
        character_name="FULL STOP",
        before=[Segment("ab", is_safe_to_print=True)],
        marked=Segment(".", is_safe_to_print=True),
        after=[Segment("cd", is_safe_to_print=True)],
        is_cut_at_start=is_cut_at_start,
        is_cut_at_end=is_cut_at_end,
    )
    report = Report([AttackPattern("Attack detected", [indicator])])

    output = present_as_terminal_output(report)

    assert_that(output.splitlines()[-2:], equal_to(expected))
