import pytest
from hamcrest import assert_that, equal_to

from patdown import InjectionError, Left, Right, ScanHit, validate_text

# Accepted text: validate_text returns Right.


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("a\N{GRINNING FACE}b", id="emoji outside the BMP: one code point"),
        pytest.param(
            "a\N{HANGUL JONGSEONG PHIEUPH-THIEUTH}b",
            id="last Hangul jongseong, below the surrogates",
        ),
        pytest.param("a\U0000e000b", id="first private use character, just above the surrogates"),
    ],
)
def test_validate_text_should_accept_text_without_surrogates(text: str) -> None:
    result = validate_text(text=text)
    assert_that(result, equal_to(Right(value=text)))


# Detected attacks: validate_text returns Left.


@pytest.mark.parametrize(
    ("text", "indexes"),
    [
        pytest.param("a\U0000d800b", [1], id="first high surrogate"),
        pytest.param("a\U0000dbffb", [1], id="last high surrogate"),
        pytest.param("a\U0000dc00b", [1], id="first low surrogate"),
        pytest.param("a\U0000dfffb", [1], id="last low surrogate"),
        pytest.param(
            "a\U0000d83d\U0000de00b",
            [1, 2],
            id="high and low surrogate: two code points in a Python str",
        ),
        pytest.param("ign\U0000dcffore", [3], id="surrogateescape byte splitting a keyword"),
    ],
)
def test_validate_text_should_detect_lone_surrogates(text: str, indexes: list[int]) -> None:
    expected = Left(
        value=[
            InjectionError(
                "Lone surrogates detected",
                hits=[
                    ScanHit(index=index, char=text[index], codepoint=f"U+{ord(text[index]):04X}")
                    for index in indexes
                ],
            )
        ]
    )
    result = validate_text(text=text)
    assert_that(result, equal_to(expected))
