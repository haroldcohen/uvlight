import pytest
from hamcrest import assert_that, equal_to

from patdown.core.either import Left, Right
from patdown.core.injection_error import InjectionError
from patdown.core.scan_hit import ScanHit
from patdown.core.validate import validate_text


@pytest.mark.parametrize(
    "text",
    [
        "❤️",  # ❤️ red heart: one emoji variation selector
        "I ❤️ NY",
        "葛\U000e0100",  # 葛 + ideographic variation selector (a real CJK glyph variant)
        "\U0001f468‍\U0001f469‍\U0001f467",  # 👨‍👩‍👧 family, joined by zero-width joiners
        "\U0001f44d\U0001f3fd",  # 👍🏽 thumbs up with a skin tone
        "\U0001f3f4\U000e0067\U000e0062\U000e0065\U000e006e\U000e0067\U000e007f",  # England flag
    ],
)
def test_validate_text_should_accept_legitimate_emoji(
    text: str,
) -> None:
    expected = Right(value=text)
    result = validate_text(text=text)
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    ("text", "expected_injection_error"),
    [
        (
            "\U0001f600\U000e0159\U000e0157\U000e015e",  # 😀 hiding the bytes of "ign"
            InjectionError(
                "Variation selector smuggling detected",
                hits=[ScanHit(index=1, char="\U000e0159", codepoint="U+E0159")],
            ),
        ),
        (
            "❤️️",  # ❤️ with a second, superfluous variation selector
            InjectionError(
                "Variation selector smuggling detected",
                hits=[ScanHit(index=1, char="️", codepoint="U+FE0F")],
            ),
        ),
        (
            "a\U000e0100",  # ideographic variation selector after a Latin letter
            InjectionError(
                "Variation selector smuggling detected",
                hits=[ScanHit(index=1, char="\U000e0100", codepoint="U+E0100")],
            ),
        ),
    ],
)
def test_validate_text_should_detect_variation_selector_smuggling(
    text: str,
    expected_injection_error: InjectionError,
) -> None:
    expected = Left(value=expected_injection_error)
    result = validate_text(text=text)
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    ("text", "expected_injection_error"),
    [],
)
def test_validate_text_should_detect_tag_character_smuggling(
    text: str,
    expected_injection_error: InjectionError,
) -> None:
    pass
