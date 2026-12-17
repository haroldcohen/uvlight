import pytest
from hamcrest import assert_that, equal_to

from patdown.core.either import Right
from patdown.core.validate import validate_text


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
