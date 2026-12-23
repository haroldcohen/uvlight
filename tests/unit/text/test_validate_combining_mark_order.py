import pytest
from hamcrest import assert_that, equal_to

from patdown import InjectionError, Left, Right, ScanHit, validate_text

# Accepted text: validate_text returns Right.


@pytest.mark.parametrize(
    "text",
    [
        pytest.param(
            "e\N{COMBINING DOT BELOW}\N{COMBINING ACUTE ACCENT}", id="marks in canonical order"
        ),
        pytest.param(
            "a\N{COMBINING ACUTE ACCENT}\N{COMBINING DIAERESIS}",
            id="two marks of one class: their order is the writer's",
        ),
        pytest.param(
            "a\N{COMBINING ACUTE ACCENT}b\N{COMBINING DOT BELOW}",
            id="a lower class on the next letter",
        ),
        pytest.param("שַׁבָּת", id="Hebrew shabbat: shin dot before patah, dagesh before qamats"),
        pytest.param("مُحَمَّد", id="Arabic Muhammad: shadda before fatha"),
    ],
)
def test_validate_text_should_accept_marks_in_order_or_on_hebrew_and_arabic_letters(
    text: str,
) -> None:
    result = validate_text(text=text)
    assert_that(result, equal_to(Right(value=text)))


# Detected attacks: validate_text returns Left.


@pytest.mark.parametrize(
    ("text", "indexes"),
    [
        pytest.param(
            "e\N{COMBINING ACUTE ACCENT}\N{COMBINING DOT BELOW}",
            [2],
            id="dot below after acute",
        ),
        pytest.param(
            "c\N{COMBINING ACUTE ACCENT}\N{COMBINING CEDILLA}", [2], id="cedilla after acute"
        ),
        pytest.param(
            "\N{COMBINING ACUTE ACCENT}\N{COMBINING DOT BELOW}a",
            [1],
            id="marks with no letter before them",
        ),
        pytest.param(
            "a\N{HEBREW POINT DAGESH OR MAPIQ}\N{HEBREW POINT PATAH}",
            [2],
            id="Hebrew points on a Latin letter",
        ),
        pytest.param(
            "e\N{COMBINING ACUTE ACCENT}\N{COMBINING DOT BELOW}"
            "o\N{COMBINING DIAERESIS}\N{COMBINING CEDILLA}",
            [2, 5],
            id="every misordered mark",
        ),
    ],
)
def test_validate_text_should_detect_misordered_combining_marks(
    text: str, indexes: list[int]
) -> None:
    expected = Left(
        value=[
            InjectionError(
                "Misordered combining marks detected",
                hits=[
                    ScanHit(index=index, char=text[index], codepoint=f"U+{ord(text[index]):04X}")
                    for index in indexes
                ],
            )
        ]
    )
    result = validate_text(text=text)
    assert_that(result, equal_to(expected))
