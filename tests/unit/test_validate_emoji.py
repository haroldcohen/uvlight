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
        pytest.param("❤\N{VARIATION SELECTOR-16}", id="red heart: one emoji variation selector"),
        pytest.param("I ❤\N{VARIATION SELECTOR-16} NY", id="red heart inside a sentence"),
        pytest.param(
            "葛\U000e0100",
            id="Han ideograph with an ideographic variation selector (a real CJK glyph variant)",
        ),
        pytest.param(
            "\U0001f468\N{ZERO WIDTH JOINER}\U0001f469\N{ZERO WIDTH JOINER}\U0001f467",
            id="family, joined by zero-width joiners",
        ),
        pytest.param("\U0001f44d\U0001f3fd", id="thumbs up with a skin tone"),
        pytest.param(
            "\U0001f3f4\U000e0067\U000e0062\U000e0065\U000e006e\U000e0067\U000e007f",
            id="England flag",
        ),
        pytest.param(
            "\U0001f3f4\U000e0067\U000e0062\U000e0073\U000e0063\U000e0074\U000e007f",
            id="Scotland flag",
        ),
        pytest.param(
            "\U0001f3f4\U000e0067\U000e0062\U000e0077\U000e006c\U000e0073\U000e007f",
            id="Wales flag",
        ),
    ],
)
def test_validate_text_should_accept_legitimate_emoji(
    text: str,
) -> None:
    expected = Right(value=text)
    result = validate_text(text=text)
    assert_that(result, equal_to(expected))


# Detected attacks: validate_text returns Left.


@pytest.mark.parametrize(
    ("text", "expected_injection_error"),
    [
        pytest.param(
            "\U0001f600\U000e0159\U000e0157\U000e015e",
            InjectionError(
                "Variation selector smuggling detected",
                hits=[ScanHit(index=1, char="\U000e0159", codepoint="U+E0159")],
            ),
            id='grinning face hiding the bytes of "ign"',
        ),
        pytest.param(
            "❤\N{VARIATION SELECTOR-16}\N{VARIATION SELECTOR-16}",
            InjectionError(
                "Variation selector smuggling detected",
                hits=[ScanHit(index=1, char="\N{VARIATION SELECTOR-16}", codepoint="U+FE0F")],
            ),
            id="red heart with a second, superfluous variation selector",
        ),
        pytest.param(
            "a\U000e0100",
            InjectionError(
                "Variation selector smuggling detected",
                hits=[ScanHit(index=1, char="\U000e0100", codepoint="U+E0100")],
            ),
            id="ideographic variation selector after a Latin letter",
        ),
        pytest.param(
            "a\N{VARIATION SELECTOR-1}\N{VARIATION SELECTOR-2} "
            "b\N{VARIATION SELECTOR-1}\N{VARIATION SELECTOR-2}",
            InjectionError(
                "Variation selector smuggling detected",
                hits=[
                    ScanHit(index=1, char="\N{VARIATION SELECTOR-1}", codepoint="U+FE00"),
                    ScanHit(index=5, char="\N{VARIATION SELECTOR-1}", codepoint="U+FE00"),
                ],
            ),
            id="two runs of variation selectors in one text",
        ),
    ],
)
def test_validate_text_should_detect_variation_selector_smuggling(
    text: str,
    expected_injection_error: InjectionError,
) -> None:
    expected = Left(value=[expected_injection_error])
    result = validate_text(text=text)
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    ("text", "expected_injection_error"),
    [
        pytest.param(
            "hi\U000e0069\U000e0067\U000e006e",
            InjectionError(
                "Tag character smuggling detected",
                hits=[ScanHit(index=2, char="\U000e0069", codepoint="U+E0069")],
            ),
            id='"hi" hiding "ign" in tag characters',
        ),
        pytest.param(
            "x\U000e0067\U000e0062\U000e0065\U000e006e\U000e0067\U000e007f",
            InjectionError(
                "Tag character smuggling detected",
                hits=[ScanHit(index=1, char="\U000e0067", codepoint="U+E0067")],
            ),
            id="England tags, no black flag",
        ),
        pytest.param(
            "\U0001f3f4\U000e0067\U000e0062\U000e0065\U000e006e\U000e0067",
            InjectionError(
                "Tag character smuggling detected",
                hits=[ScanHit(index=1, char="\U000e0067", codepoint="U+E0067")],
            ),
            id="England, no cancel tag",
        ),
        pytest.param(
            "\U0001f3f4\U000e0069\U000e0067\U000e006e\U000e007f",
            InjectionError(
                "Tag character smuggling detected",
                hits=[ScanHit(index=1, char="\U000e0069", codepoint="U+E0069")],
            ),
            id='well-formed flag sequence used to hide "ign" (only England, Scotland, Wales exist)',
        ),
        pytest.param(
            "\U0001f3f4\U000e0067\U000e0062\U000e0069\U000e0067\U000e006e\U000e007f",
            InjectionError(
                "Tag character smuggling detected",
                hits=[ScanHit(index=1, char="\U000e0067", codepoint="U+E0067")],
            ),
            id='made-up flag: region "gb", subdivision "ign"',
        ),
        pytest.param(
            "\U0001f3f4\U000e0075\U000e0073\U000e0065\U000e006e\U000e0067\U000e007f",
            InjectionError(
                "Tag character smuggling detected",
                hits=[ScanHit(index=1, char="\U000e0075", codepoint="U+E0075")],
            ),
            id='made-up flag: region "us", subdivision "eng"',
        ),
        pytest.param(
            "\U0001f3f4\U000e0067\U000e0062\U000e0065\U000e006e\U000e0067\U000e007f\U000e0069",
            InjectionError(
                "Tag character smuggling detected",
                hits=[ScanHit(index=7, char="\U000e0069", codepoint="U+E0069")],
            ),
            id='England flag followed by a hidden "i"',
        ),
    ],
)
def test_validate_text_should_detect_tag_character_smuggling(
    text: str,
    expected_injection_error: InjectionError,
) -> None:
    expected = Left(value=[expected_injection_error])
    result = validate_text(text=text)
    assert_that(result, equal_to(expected))
