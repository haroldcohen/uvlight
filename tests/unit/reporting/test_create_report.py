import pytest
from hamcrest import assert_that, equal_to

from uvlight import InjectionError
from uvlight.core.reporting.create_report import create_report
from uvlight.core.reporting.report import Report, Segment
from uvlight.core.scan_hit import create_scan_hit


@pytest.mark.parametrize(
    ("text", "index", "line", "column"),
    [
        pytest.param("\N{CYRILLIC SMALL LETTER A}pple", 0, 1, 1, id="first-character"),
        pytest.param("Pay p\N{CYRILLIC SMALL LETTER A}ypal now", 5, 1, 6, id="middle-of-the-line"),
        pytest.param("Hello\nPay p\N{CYRILLIC SMALL LETTER A}ypal", 11, 2, 6, id="second-line"),
        pytest.param("\n\N{CYRILLIC SMALL LETTER A}", 1, 2, 1, id="after-an-empty-first-line"),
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


def test_create_report_should_report_the_original_character_at_an_encoded_indicator() -> None:
    text = "go xn--pypal-4ve.invalid"
    hit = create_scan_hit(3, "\N{CYRILLIC SMALL LETTER A}")
    errors = [InjectionError("Cyrillic homoglyphs detected in a punycode label", hits=[hit])]

    report = create_report(text, errors)

    [attack_pattern] = report.attack_patterns
    [indicator] = attack_pattern.indicators
    assert_that((indicator.marked.text, indicator.codepoint), equal_to(("x", "U+0430")))


def test_create_report_should_report_every_indicator_in_the_order_of_the_errors() -> None:
    text = "b\N{RIGHT-TO-LEFT OVERRIDE}\N{CYRILLIC SMALL LETTER A}\N{CYRILLIC SMALL LETTER IE}"
    errors = [
        InjectionError(
            "Cyrillic homoglyphs detected",
            hits=[create_scan_hit(2, text[2]), create_scan_hit(3, text[3])],
        ),
        InjectionError("Bidi spoofing detected", hits=[create_scan_hit(1, text[1])]),
    ]

    report = create_report(text, errors)

    reported = [
        (attack_pattern.name, [indicator.codepoint for indicator in attack_pattern.indicators])
        for attack_pattern in report.attack_patterns
    ]
    expected = [
        ("Cyrillic homoglyphs detected", ["U+0430", "U+0435"]),
        ("Bidi spoofing detected", ["U+202E"]),
    ]
    assert_that(reported, equal_to(expected))


def test_create_report_should_report_no_attack_patterns_for_clean_input() -> None:
    report = create_report("Hello", [])

    assert_that(report, equal_to(Report(attack_patterns=[])))


def test_create_report_should_report_non_ascii_indicators_as_unsafe_to_print() -> None:
    text = "p\N{CYRILLIC SMALL LETTER A}y caf\N{LATIN SMALL LETTER E WITH ACUTE} \N{TAG SPACE}!"
    errors = [
        InjectionError("Cyrillic homoglyphs detected", hits=[create_scan_hit(1, text[1])]),
        InjectionError("Tag character smuggling detected", hits=[create_scan_hit(9, text[9])]),
    ]

    report = create_report(text, errors)

    [indicator] = report.attack_patterns[0].indicators
    assert_that(indicator.before, equal_to([Segment("p", is_safe_to_print=True)]))
    assert_that(
        indicator.marked,
        equal_to(Segment("\N{CYRILLIC SMALL LETTER A}", is_safe_to_print=False)),
    )
    assert_that(
        indicator.after,
        equal_to(
            [
                Segment("y caf\N{LATIN SMALL LETTER E WITH ACUTE} ", is_safe_to_print=True),
                Segment("\N{TAG SPACE}", is_safe_to_print=False),
                Segment("!", is_safe_to_print=True),
            ]
        ),
    )


@pytest.mark.parametrize(
    "char",
    [
        pytest.param("\r", id="lone-carriage-return"),
        pytest.param("\N{ZERO WIDTH JOINER}", id="zero-width-joiner"),
        pytest.param("\N{RIGHT-TO-LEFT OVERRIDE}", id="bidi-control"),
        pytest.param("\N{ESCAPE}", id="escape"),
    ],
)
def test_create_report_should_report_unprintable_characters_as_unsafe_to_print(char: str) -> None:
    text = f"\N{CYRILLIC SMALL LETTER A}b{char}c"
    errors = [InjectionError("Cyrillic homoglyphs detected", hits=[create_scan_hit(0, text[0])])]

    report = create_report(text, errors)

    [attack_pattern] = report.attack_patterns
    [indicator] = attack_pattern.indicators
    expected = [
        Segment("b", is_safe_to_print=True),
        Segment(char, is_safe_to_print=False),
        Segment("c", is_safe_to_print=True),
    ]
    assert_that(indicator.after, equal_to(expected))


def test_create_report_should_report_printable_ascii_indicators_as_safe_to_print() -> None:
    text = "a/%2e%2e/b"
    errors = [InjectionError("Path traversal detected", hits=[create_scan_hit(2, "%")])]

    report = create_report(text, errors)

    [attack_pattern] = report.attack_patterns
    [indicator] = attack_pattern.indicators
    assert_that(indicator.marked, equal_to(Segment("%", is_safe_to_print=True)))


@pytest.mark.parametrize(
    ("before", "after", "is_cut_at_start", "is_cut_at_end"),
    [
        pytest.param(40, 40, False, False, id="line-fits"),
        pytest.param(41, 40, True, False, id="one-too-many-before"),
        pytest.param(40, 41, False, True, id="one-too-many-after"),
    ],
)
def test_create_report_should_report_at_most_40_characters_on_each_side_of_an_indicator(
    before: int, after: int, is_cut_at_start: bool, is_cut_at_end: bool
) -> None:
    text = f"Hello\n{'b' * before}\N{CYRILLIC SMALL LETTER A}{'c' * after}\nBye"
    index = 6 + before
    errors = [InjectionError("Attack detected", hits=[create_scan_hit(index, text[index])])]

    report = create_report(text, errors)

    [attack_pattern] = report.attack_patterns
    [indicator] = attack_pattern.indicators
    assert_that(indicator.column, equal_to(before + 1))
    assert_that(indicator.before, equal_to([Segment("b" * 40, is_safe_to_print=True)]))
    assert_that(indicator.after, equal_to([Segment("c" * 40, is_safe_to_print=True)]))
    assert_that(
        (indicator.is_cut_at_start, indicator.is_cut_at_end),
        equal_to((is_cut_at_start, is_cut_at_end)),
    )
