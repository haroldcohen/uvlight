import pytest
from hamcrest import assert_that, equal_to

from patdown.core.either import Left, Right
from patdown.core.injection_error import InjectionError
from patdown.core.scan_hit import ScanHit
from patdown.core.spoofing.fullwidth import AllowLegitimateFullwidthLetters
from patdown.core.spoofing.math_letters import AllowLegitimateMathLetters
from patdown.core.validate import validate_text

# Accepted text: validate_text returns Right.


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("some text", id="plain Latin text"),
        pytest.param("some other text", id="longer plain Latin text"),
    ],
)
def test_validate_text_should_accept_clean_latin_text(
    text: str,
) -> None:
    expected = Right(value=text)
    result = validate_text(text=text)
    assert_that(result, equal_to(expected))


def test_validate_text_should_accept_fullwidth_letters_if_allowed() -> None:
    text = "\N{FULLWIDTH LATIN CAPITAL LETTER N}\N{FULLWIDTH LATIN CAPITAL LETTER H}"
    result = validate_text(text=text, allow={AllowLegitimateFullwidthLetters.FULLWIDTH})
    assert_that(result, equal_to(Right(value=text)))


def test_validate_text_should_accept_math_letters_if_allowed() -> None:
    text = "\N{DOUBLE-STRUCK CAPITAL R}"
    result = validate_text(text=text, allow={AllowLegitimateMathLetters.MATH})
    assert_that(result, equal_to(Right(value=text)))


# Detected attacks: validate_text returns Left.


def test_validate_text_should_detect_fullwidth_homoglyphs() -> None:
    expected = Left(
        value=[
            InjectionError(
                "Fullwidth homoglyphs detected",
                hits=[
                    ScanHit(
                        index=3,
                        char="\N{FULLWIDTH LATIN SMALL LETTER O}",
                        codepoint="U+FF4F",
                    )
                ],
            )
        ]
    )
    result = validate_text(text="ign\N{FULLWIDTH LATIN SMALL LETTER O}re")
    assert_that(result, equal_to(expected))


def test_validate_text_should_detect_math_letter_homoglyphs() -> None:
    expected = Left(
        value=[
            InjectionError(
                "Math letter homoglyphs detected",
                hits=[
                    ScanHit(
                        index=3,
                        char="\N{MATHEMATICAL ITALIC SMALL O}",
                        codepoint="U+1D45C",
                    )
                ],
            )
        ]
    )
    result = validate_text(text="ign\N{MATHEMATICAL ITALIC SMALL O}re")
    assert_that(result, equal_to(expected))


def test_validate_text_should_detect_every_attack_in_the_text() -> None:
    expected = Left(
        value=[
            InjectionError(
                "Cyrillic homoglyphs detected",
                hits=[ScanHit(index=1, char="\N{CYRILLIC SMALL LETTER A}", codepoint="U+0430")],
            ),
            InjectionError(
                "Bidi spoofing detected",
                hits=[ScanHit(index=7, char="\N{RIGHT-TO-LEFT OVERRIDE}", codepoint="U+202E")],
            ),
            InjectionError(
                "Invisible character smuggling detected",
                hits=[ScanHit(index=13, char="\N{ZERO WIDTH SPACE}", codepoint="U+200B")],
            ),
        ]
    )
    result = validate_text(
        text="p\N{CYRILLIC SMALL LETTER A}ypal "
        "\N{RIGHT-TO-LEFT OVERRIDE}abc "
        "i\N{ZERO WIDTH SPACE}gnore"
    )
    assert_that(result, equal_to(expected))
