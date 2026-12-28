import pytest
from hamcrest import assert_that, equal_to

from patdown import Either, InjectionError, Left, Right, ScanHit, validate

# Accepted text: validate returns Right.


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("some text", id="plain Latin text"),
        pytest.param("some other text", id="longer plain Latin text"),
    ],
)
def test_validate_should_accept_clean_latin_text(
    text: str,
) -> None:
    expected = Right(value=text)
    result: Either[list[InjectionError], str] = validate(text=text)
    assert_that(result, equal_to(expected))


# Detected attacks: validate returns Left.


def test_validate_should_detect_every_attack_in_the_text() -> None:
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
    result = validate(
        text="p\N{CYRILLIC SMALL LETTER A}ypal "
        "\N{RIGHT-TO-LEFT OVERRIDE}abc "
        "i\N{ZERO WIDTH SPACE}gnore"
    )
    assert_that(result, equal_to(expected))
