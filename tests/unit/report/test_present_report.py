from hamcrest import assert_that, equal_to

from patdown import InjectionError, Report, present_report
from patdown.core.scan_hit import create_scan_hit


def test_present_report_should_report_through_the_given_view() -> None:
    def present_names(report: Report) -> str:
        return ", ".join(attack_pattern.name for attack_pattern in report.attack_patterns)

    text = "\N{CYRILLIC SMALL LETTER A}\N{RIGHT-TO-LEFT OVERRIDE}"
    errors = [
        InjectionError("Cyrillic homoglyphs detected", hits=[create_scan_hit(0, text[0])]),
        InjectionError("Bidi spoofing detected", hits=[create_scan_hit(1, text[1])]),
    ]

    output = present_report(text, errors, view=present_names)

    assert_that(output, equal_to("Cyrillic homoglyphs detected, Bidi spoofing detected"))
