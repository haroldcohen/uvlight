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


@pytest.mark.parametrize(
    ("char", "character_name"),
    [
        pytest.param("\N{CYRILLIC SMALL LETTER A}", "CYRILLIC SMALL LETTER A", id="letter"),
        pytest.param("\N{RIGHT-TO-LEFT OVERRIDE}", "RIGHT-TO-LEFT OVERRIDE", id="bidi-control"),
        pytest.param("\N{ESCAPE}", None, id="control-character-without-a-name"),
        pytest.param("\ud800", None, id="lone-surrogate-without-a-name"),
    ],
)
def test_create_report_should_report_the_character_name_of_an_indicator(
    char: str, character_name: str | None
) -> None:
    errors = [InjectionError("Attack detected", hits=[create_scan_hit(0, char)])]

    report = create_report(char, errors)

    [attack_pattern] = report.attack_patterns
    [indicator] = attack_pattern.indicators
    assert_that(indicator.character_name, equal_to(character_name))


@pytest.mark.parametrize(
    ("text", "index", "line"),
    [
        pytest.param(
            "Pay p\N{CYRILLIC SMALL LETTER A}ypal now",
            5,
            ("Pay p", "\N{CYRILLIC SMALL LETTER A}", "ypal now"),
            id="only-line",
        ),
        pytest.param(
            "Hello\nPay p\N{CYRILLIC SMALL LETTER A}ypal\nBye",
            11,
            ("Pay p", "\N{CYRILLIC SMALL LETTER A}", "ypal"),
            id="between-two-other-lines",
        ),
        pytest.param(
            "Hello\r\nPay p\N{CYRILLIC SMALL LETTER A}ypal\r\nBye",
            12,
            ("Pay p", "\N{CYRILLIC SMALL LETTER A}", "ypal"),
            id="between-windows-line-breaks",
        ),
        pytest.param(
            "Hello\rp\N{CYRILLIC SMALL LETTER A}y\r",
            7,
            ("Hello\rp", "\N{CYRILLIC SMALL LETTER A}", "y\r"),
            id="lone-carriage-returns-stay-in-the-line",
        ),
    ],
)
def test_create_report_should_report_the_line_around_an_indicator(
    text: str, index: int, line: tuple[str, str, str]
) -> None:
    errors = [InjectionError("Attack detected", hits=[create_scan_hit(index, text[index])])]

    report = create_report(text, errors)

    [attack_pattern] = report.attack_patterns
    [indicator] = attack_pattern.indicators
    before = "".join(segment.text for segment in indicator.before)
    after = "".join(segment.text for segment in indicator.after)
    assert_that((before, indicator.marked.text, after), equal_to(line))
