import pytest
from hamcrest import assert_that, equal_to

from patdown.core.either import Left, Right
from patdown.core.injection_error import InjectionError
from patdown.core.validate import validate_text


@pytest.mark.parametrize(
    "text",
    [
        "\u0456",
        "\u0436\u0438\u0437\u043d\u044c",  # жизнь ("life"), all Cyrillic, no Latin lookalikes
    ]
)
def test_validate_text_should_accept_clean_cyrillic_text(
        text: str,
) -> None:
    expected = Right(value=text)
    result = validate_text(text=text)
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    "text",
    [
        "p\u0430ypal",
    ]
)
def test_validate_text_should_detect_cyrillic_homoglyph(
        text: str,
) -> None:
    expected = Left(value=InjectionError("Cyrillic characters detected"))
    result = validate_text(text=text)
    assert_that(result, equal_to(expected))
