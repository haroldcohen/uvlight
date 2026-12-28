import pytest
from hamcrest import assert_that, equal_to

from patdown import InjectionError, Left, Right, ScanHit, validate_text

# Accepted text: validate_text returns Right.


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("50% off", id="lone percent sign"),
        pytest.param("50%25 off", id="encoded percent sign"),
        pytest.param("%78n--mnchen-3ya.invalid", id="clean punycode label behind an escape"),
    ],
)
def test_validate_text_should_accept_clean_percent_encoding(text: str) -> None:
    result = validate_text(text)
    assert_that(result, equal_to(Right(value=text)))


# Detected attacks: validate_text returns Left.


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
def test_validate_text_should_detect_attacks_behind_percent_encoding_where_they_are_in_the_text(
    text: str, index: int, char: str, attack: str
) -> None:
    expected = Left(
        value=[
            InjectionError(
                attack, hits=[ScanHit(index=index, char=char, codepoint=f"U+{ord(char):04X}")]
            )
        ]
    )
    result = validate_text(text)
    assert_that(result, equal_to(expected))


def test_validate_text_should_detect_two_attacks_in_one_run_of_escapes_once() -> None:
    expected = Left(
        value=[
            InjectionError(
                "Bidi spoofing detected", hits=[ScanHit(index=0, char="%", codepoint="U+0025")]
            )
        ]
    )
    result = validate_text("%E2%80%AE%E2%80%AE")
    assert_that(result, equal_to(expected))
