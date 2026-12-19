import pytest
from hamcrest import assert_that, equal_to

from patdown.core.either import Left, Right
from patdown.core.injection_error import InjectionError
from patdown.core.scan_hit import ScanHit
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


# Detected attacks: validate_text returns Left.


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
