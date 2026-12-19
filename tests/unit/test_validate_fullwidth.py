import pytest
from hamcrest import assert_that, equal_to

from patdown.core.either import Left, Right
from patdown.core.injection_error import InjectionError
from patdown.core.scan_hit import ScanHit
from patdown.core.spoofing.fullwidth import AllowLegitimateFullwidthLetters
from patdown.core.validate import validate_text

FULLWIDTH_PAYPAL = (
    "\N{FULLWIDTH LATIN SMALL LETTER P}\N{FULLWIDTH LATIN SMALL LETTER A}"
    "\N{FULLWIDTH LATIN SMALL LETTER Y}\N{FULLWIDTH LATIN SMALL LETTER P}"
    "\N{FULLWIDTH LATIN SMALL LETTER A}\N{FULLWIDTH LATIN SMALL LETTER L}"
)

# Accepted text: validate_text returns Right.


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("paypal 2026", id="ASCII letters and digits"),
        pytest.param(
            "\N{CJK UNIFIED IDEOGRAPH-4F60}\N{CJK UNIFIED IDEOGRAPH-597D}\N{FULLWIDTH COMMA}"
            "\N{CJK UNIFIED IDEOGRAPH-4E16}\N{CJK UNIFIED IDEOGRAPH-754C}"
            "\N{FULLWIDTH EXCLAMATION MARK}",
            id="Chinese with fullwidth punctuation",
        ),
        pytest.param(
            "\N{CJK UNIFIED IDEOGRAPH-65E5}\N{CJK UNIFIED IDEOGRAPH-672C}\N{IDEOGRAPHIC SPACE}"
            "\N{CJK UNIFIED IDEOGRAPH-8A9E}",
            id="Japanese with an IDEOGRAPHIC SPACE",
        ),
        pytest.param(
            "\N{HALFWIDTH KATAKANA LETTER KA}\N{HALFWIDTH KATAKANA LETTER NA}",
            id="halfwidth katakana: narrow, not wide",
        ),
    ],
)
def test_validate_text_should_accept_clean_text(text: str) -> None:
    result = validate_text(text=text)
    assert_that(result, equal_to(Right(value=text)))


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("\N{FULLWIDTH SOLIDUS}", id="FULLWIDTH SOLIDUS, just below DIGIT ZERO"),
        pytest.param("\N{FULLWIDTH COLON}", id="FULLWIDTH COLON, just above DIGIT NINE"),
        pytest.param(
            "\N{FULLWIDTH COMMERCIAL AT}", id="FULLWIDTH COMMERCIAL AT, just below CAPITAL A"
        ),
        pytest.param(
            "\N{FULLWIDTH LEFT SQUARE BRACKET}",
            id="FULLWIDTH LEFT SQUARE BRACKET, just above CAPITAL Z",
        ),
        pytest.param("\N{FULLWIDTH GRAVE ACCENT}", id="FULLWIDTH GRAVE ACCENT, just below SMALL A"),
        pytest.param(
            "\N{FULLWIDTH LEFT CURLY BRACKET}",
            id="FULLWIDTH LEFT CURLY BRACKET, just above SMALL Z",
        ),
    ],
)
def test_validate_text_should_accept_neighbours_of_fullwidth_letters(
    text: str,
) -> None:
    result = validate_text(text=text)
    assert_that(result, equal_to(Right(value=text)))


def test_validate_text_should_accept_fullwidth_letters_if_allowed() -> None:
    result = validate_text(text=FULLWIDTH_PAYPAL, allow={AllowLegitimateFullwidthLetters.FULLWIDTH})
    assert_that(result, equal_to(Right(value=FULLWIDTH_PAYPAL)))


# Detected attacks: validate_text returns Left.


@pytest.mark.parametrize(
    ("text", "indexes"),
    [
        pytest.param(FULLWIDTH_PAYPAL, [0, 1, 2, 3, 4, 5], id="paypal in fullwidth letters"),
        pytest.param(
            "ign\N{FULLWIDTH LATIN SMALL LETTER O}re", [3], id="one fullwidth o in ignore"
        ),
        pytest.param("\N{FULLWIDTH DIGIT ZERO}", [0], id="FULLWIDTH DIGIT ZERO"),
        pytest.param("\N{FULLWIDTH DIGIT NINE}", [0], id="FULLWIDTH DIGIT NINE"),
        pytest.param("\N{FULLWIDTH LATIN CAPITAL LETTER A}", [0], id="FULLWIDTH CAPITAL A"),
        pytest.param("\N{FULLWIDTH LATIN CAPITAL LETTER Z}", [0], id="FULLWIDTH CAPITAL Z"),
        pytest.param("\N{FULLWIDTH LATIN SMALL LETTER A}", [0], id="FULLWIDTH SMALL A"),
        pytest.param("\N{FULLWIDTH LATIN SMALL LETTER Z}", [0], id="FULLWIDTH SMALL Z"),
    ],
)
def test_validate_text_should_detect_fullwidth_letters_and_digits(
    text: str, indexes: list[int]
) -> None:
    expected = Left(
        value=[
            InjectionError(
                "Fullwidth homoglyphs detected",
                hits=[
                    ScanHit(index=index, char=text[index], codepoint=f"U+{ord(text[index]):04X}")
                    for index in indexes
                ],
            )
        ]
    )
    result = validate_text(text=text)
    assert_that(result, equal_to(expected))
