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
