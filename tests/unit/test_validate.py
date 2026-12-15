import pytest
from hamcrest import assert_that, equal_to

from patdown.core.either import Left, Right
from patdown.core.injection_error import InjectionError
from patdown.core.validate import validate_text


@pytest.mark.parametrize(
    "text",
    [
        "some text",
        "some other text",
    ]
)
def test_validate_text_should_accept_clean_latin_text(
        text: str,
) -> None:
    expected = Right(value=text)
    result = validate_text(text=text)
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    "text",
    [
        "\u0456",  # noqa: RUF001 - deliberate Cyrillic homoglyph
        "p\u0430ypal",  # noqa: RUF001 - deliberate Cyrillic homoglyph
    ]
)
def test_validate_text_should_detect_cyrillic_homoglyph(
        text: str,
) -> None:
    expected = Left(value=InjectionError("Cyrillic characters detected"))
    result = validate_text(text=text)
    assert_that(result, equal_to(expected))
