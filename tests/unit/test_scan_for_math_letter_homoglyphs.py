import pytest
from hamcrest import assert_that, equal_to

from patdown.core.scan_hit import ScanHit
from patdown.core.spoofing.math_letters import (
    AllowLegitimateMathLetters,
    scan_for_math_letter_homoglyphs,
)

NOTHING_ALLOWED = AllowLegitimateMathLetters(0)
BOLD_PAYPAL = (
    "\N{MATHEMATICAL BOLD SMALL P}\N{MATHEMATICAL BOLD SMALL A}"
    "\N{MATHEMATICAL BOLD SMALL Y}\N{MATHEMATICAL BOLD SMALL P}"
    "\N{MATHEMATICAL BOLD SMALL A}\N{MATHEMATICAL BOLD SMALL L}"
)

# Accepted text: scan_for_math_letter_homoglyphs finds no hit.


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("x = 2", id="ASCII letters and digits"),
        pytest.param(
            "\N{GREEK SMALL LETTER ALPHA}\N{GREEK SMALL LETTER BETA}", id="ordinary Greek letters"
        ),
        pytest.param("m\N{SUPERSCRIPT TWO}", id="SUPERSCRIPT TWO: a superscript, not a font"),
        pytest.param("Brand\N{TRADE MARK SIGN}", id="TRADE MARK SIGN: a superscript, not a font"),
        pytest.param("\N{VULGAR FRACTION ONE HALF}", id="VULGAR FRACTION ONE HALF"),
        pytest.param("\N{LATIN SMALL LIGATURE FI}le", id="LATIN SMALL LIGATURE FI"),
        pytest.param("\N{ALEF SYMBOL}0", id="ALEF SYMBOL: compatibility, not a font"),
        pytest.param(
            "\N{SIGNWRITING HAND-FIST INDEX}",
            id="SIGNWRITING HAND-FIST INDEX, just above the math letters",
        ),
    ],
)
def test_scan_for_math_letter_homoglyphs_should_accept_clean_text(text: str) -> None:
    result = scan_for_math_letter_homoglyphs(text, NOTHING_ALLOWED)
    assert_that(result, equal_to([]))


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("\N{MATHEMATICAL BOLD NABLA}", id="MATHEMATICAL BOLD NABLA"),
        pytest.param("\N{DOUBLE-STRUCK N-ARY SUMMATION}", id="DOUBLE-STRUCK N-ARY SUMMATION"),
    ],
)
def test_scan_for_math_letter_homoglyphs_should_accept_math_symbols(text: str) -> None:
    result = scan_for_math_letter_homoglyphs(text, NOTHING_ALLOWED)
    assert_that(result, equal_to([]))


def test_scan_for_math_letter_homoglyphs_should_accept_math_letters_if_allowed() -> None:
    result = scan_for_math_letter_homoglyphs(BOLD_PAYPAL, AllowLegitimateMathLetters.MATH)
    assert_that(result, equal_to([]))


# Detected attacks: scan_for_math_letter_homoglyphs returns a hit per math letter or digit.


@pytest.mark.parametrize(
    ("text", "indexes"),
    [
        pytest.param(BOLD_PAYPAL, [0, 1, 2, 3, 4, 5], id="paypal in bold math letters"),
        pytest.param("ign\N{MATHEMATICAL ITALIC SMALL O}re", [3], id="one italic math o in ignore"),
        pytest.param("\N{MATHEMATICAL BOLD CAPITAL A}", [0], id="MATHEMATICAL BOLD CAPITAL A"),
        pytest.param(
            "\N{MATHEMATICAL MONOSPACE DIGIT NINE}", [0], id="MATHEMATICAL MONOSPACE DIGIT NINE"
        ),
        pytest.param("\N{MATHEMATICAL BOLD SMALL ALPHA}", [0], id="MATHEMATICAL BOLD SMALL ALPHA"),
        pytest.param("\N{PLANCK CONSTANT}", [0], id="PLANCK CONSTANT: italic h"),
        pytest.param("\N{DOUBLE-STRUCK CAPITAL R}", [0], id="DOUBLE-STRUCK CAPITAL R"),
        pytest.param("5 \N{SCRIPT SMALL L}", [2], id="SCRIPT SMALL L"),
        pytest.param("\N{HEBREW LETTER WIDE ALEF}", [0], id="HEBREW LETTER WIDE ALEF"),
        pytest.param("\N{ARABIC MATHEMATICAL ALEF}", [0], id="ARABIC MATHEMATICAL ALEF"),
        pytest.param("\N{OUTLINED DIGIT ZERO}", [0], id="OUTLINED DIGIT ZERO"),
        pytest.param("\N{SEGMENTED DIGIT ZERO}", [0], id="SEGMENTED DIGIT ZERO"),
    ],
)
def test_scan_for_math_letter_homoglyphs_should_detect_math_letters_and_digits(
    text: str, indexes: list[int]
) -> None:
    expected = [
        ScanHit(index=index, char=text[index], codepoint=f"U+{ord(text[index]):04X}")
        for index in indexes
    ]
    result = scan_for_math_letter_homoglyphs(text, NOTHING_ALLOWED)
    assert_that(result, equal_to(expected))
