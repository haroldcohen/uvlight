import pytest
from hamcrest import assert_that, equal_to

from patdown import InjectionError, Left, Right, ScanHit, validate

# Accepted text: validate returns Right.


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("50% off", id="lone percent sign"),
        pytest.param("50%25 off", id="encoded percent sign"),
        pytest.param("%78n--mnchen-3ya.invalid", id="clean punycode label behind an escape"),
        pytest.param("q1%20draft.pdf", id="encoded space"),
        pytest.param("caf%C3%A9/q1.pdf", id="encoded e with acute accent"),
    ],
)
def test_validate_should_accept_clean_percent_encoding(text: str) -> None:
    result = validate(text)
    assert_that(result, equal_to(Right(value=text)))


# Detected attacks: validate returns Left.


@pytest.mark.parametrize(
    ("text", "index", "char", "attack"),
    [
        pytest.param(
            "%78n--pypal-4ve.invalid",
            0,
            "\N{CYRILLIC SMALL LETTER A}",
            "Cyrillic homoglyphs detected in a punycode label",
            id="spoofed label with an encoded x",
        ),
        pytest.param(
            "a%20b xn--pypal-4ve.invalid",
            6,
            "\N{CYRILLIC SMALL LETTER A}",
            "Cyrillic homoglyphs detected in a punycode label",
            id="spoofed label after an escape",
        ),
        pytest.param(
            "a%20b xn--zz",
            6,
            "x",
            "Malformed punycode detected",
            id="broken label after an escape",
        ),
        pytest.param(
            "xn--mnchen-3ya %E2%80%AE",
            15,
            "%",
            "Bidi spoofing detected",
            id="encoded bidi control after a clean label",
        ),
        pytest.param(
            "a%20b %c0%ae",
            6,
            "%",
            "Malformed percent-encoding detected",
            id="overlong dot after an escape",
        ),
    ],
)
def test_validate_should_detect_attacks_behind_percent_encoding_where_they_are_in_the_text(
    text: str, index: int, char: str, attack: str
) -> None:
    expected = Left(
        value=[
            InjectionError(
                attack, hits=[ScanHit(index=index, char=char, codepoint=f"U+{ord(char):04X}")]
            )
        ]
    )
    result = validate(text)
    assert_that(result, equal_to(expected))


def test_validate_should_detect_two_attacks_in_one_run_of_escapes_once() -> None:
    expected = Left(
        value=[
            InjectionError(
                "Bidi spoofing detected", hits=[ScanHit(index=0, char="%", codepoint="U+0025")]
            )
        ]
    )
    result = validate("%E2%80%AE%E2%80%AE")
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    ("path", "indexes"),
    [
        pytest.param("%2e%2e%2fetc/passwd", [0], id="encoded parent segment"),
        pytest.param("reports/%2e%2e/etc", [8], id="encoded dots between slashes"),
        pytest.param("reports/..%2fetc", [8], id="literal dots before an encoded slash"),
        pytest.param("reports/..%5cetc", [8], id="literal dots before an encoded backslash"),
        pytest.param("%252e%252e%252fetc", [0], id="double encoded parent segment"),
        pytest.param("%2e%2e%2f%2e%2e%2fetc", [0], id="two parent segments in one run"),
        pytest.param("%2e%2e/%2e%2e/etc", [0, 7], id="two parent segments in two runs"),
    ],
)
def test_validate_should_detect_percent_encoded_path_traversal(
    path: str, indexes: list[int]
) -> None:
    expected = Left(
        value=[
            InjectionError(
                "Path traversal detected",
                hits=[
                    ScanHit(index=index, char=path[index], codepoint=f"U+{ord(path[index]):04X}")
                    for index in indexes
                ],
            )
        ]
    )
    result = validate(path)
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    ("path", "index", "attack"),
    [
        pytest.param("%2fetc/passwd", 0, "Rooted path detected", id="encoded leading slash"),
        pytest.param(
            "%2e%2e%2e/q1.pdf", 0, "Trailing dots or spaces detected", id="three encoded dots"
        ),
        pytest.param(
            "q1%00.pdf", 2, "Control character smuggling detected", id="encoded null byte"
        ),
        pytest.param(
            "q1%E2%80%AE.pdf", 2, "Bidi spoofing detected", id="encoded RIGHT-TO-LEFT OVERRIDE"
        ),
        pytest.param(
            "%EF%BC%8E%EF%BC%8E/etc",
            0,
            "Dot and slash homoglyphs detected",
            id="encoded FULLWIDTH FULL STOPs",
        ),
    ],
)
def test_validate_should_detect_attacks_hidden_in_percent_encoding(
    path: str, index: int, attack: str
) -> None:
    expected = Left(
        value=[
            InjectionError(
                attack,
                hits=[
                    ScanHit(index=index, char=path[index], codepoint=f"U+{ord(path[index]):04X}")
                ],
            )
        ]
    )
    result = validate(path)
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    ("path", "index"),
    [
        pytest.param("%c0%ae%c0%ae/etc", 0, id="overlong dots"),
        pytest.param("%25c0%25ae%25c0%25ae/etc", 0, id="double encoded overlong dots"),
    ],
)
def test_validate_should_detect_malformed_percent_encoding(path: str, index: int) -> None:
    expected = Left(
        value=[
            InjectionError(
                "Malformed percent-encoding detected",
                hits=[
                    ScanHit(index=index, char=path[index], codepoint=f"U+{ord(path[index]):04X}")
                ],
            )
        ]
    )
    result = validate(path)
    assert_that(result, equal_to(expected))
