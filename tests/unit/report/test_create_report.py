import pytest
from hamcrest import assert_that, equal_to

from patdown import InjectionError
from patdown.api.create_report import create_report
from patdown.core.scan_hit import create_scan_hit


@pytest.mark.parametrize(
    ("text", "index", "line", "column"),
    [
        pytest.param("\N{CYRILLIC SMALL LETTER A}pple", 0, 1, 1, id="first-character"),
        pytest.param("Pay p\N{CYRILLIC SMALL LETTER A}ypal now", 5, 1, 6, id="middle-of-the-line"),
        pytest.param("Hello\nPay p\N{CYRILLIC SMALL LETTER A}ypal", 11, 2, 6, id="second-line"),
    ],
)
def test_create_report_should_report_the_line_and_column_of_an_indicator(
    text: str, index: int, line: int, column: int
) -> None:
    hit = create_scan_hit(index, text[index])
    errors = [InjectionError("Cyrillic homoglyphs detected", hits=[hit])]

    report = create_report(text, errors)

    [attack_pattern] = report.attack_patterns
    [indicator] = attack_pattern.indicators
    assert_that((indicator.line, indicator.column), equal_to((line, column)))


@pytest.mark.parametrize(
    "name",
    [
        pytest.param("Cyrillic homoglyphs detected", id="in-plain-text"),
        pytest.param("Cyrillic homoglyphs detected in a punycode label", id="in-a-punycode-label"),
    ],
)
def test_create_report_should_report_the_name_of_an_attack_pattern(name: str) -> None:
    text = "\N{CYRILLIC SMALL LETTER A}pple"
    errors = [InjectionError(name, hits=[create_scan_hit(0, text[0])])]

    report = create_report(text, errors)

    [attack_pattern] = report.attack_patterns
    assert_that(attack_pattern.name, equal_to(name))


@pytest.mark.parametrize(
    ("char", "codepoint"),
    [
        pytest.param("\N{CYRILLIC SMALL LETTER A}", "U+0430", id="four-digits"),
        pytest.param("\N{TAG LATIN SMALL LETTER A}", "U+E0061", id="five-digits"),
    ],
)
def test_create_report_should_report_the_code_point_of_an_indicator(
    char: str, codepoint: str
) -> None:
    errors = [InjectionError("Attack detected", hits=[create_scan_hit(0, char)])]

    report = create_report(char, errors)

    [attack_pattern] = report.attack_patterns
    [indicator] = attack_pattern.indicators
    assert_that(indicator.codepoint, equal_to(codepoint))
