import pytest
from hamcrest import assert_that, equal_to

from patdown import InjectionError, Left, Right, ScanHit, validate_text

# Accepted text: validate_text returns Right.


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("secret office key", id="ASCII letters"),
        pytest.param("Stra\N{LATIN SMALL LETTER SHARP S}e", id="SHARP S: German spelling"),
        pytest.param("Patdown\N{TRADE MARK SIGN}", id="TRADE MARK SIGN"),
        pytest.param("m\N{SUPERSCRIPT TWO}", id="SUPERSCRIPT TWO"),
        pytest.param("\N{CIRCLED DIGIT ONE} first", id="CIRCLED DIGIT ONE"),
        pytest.param("\N{SQUARED HV}", id="SQUARED HV: squared word, not a squared letter"),
    ],
)
def test_validate_text_should_accept_clean_text(text: str) -> None:
    result = validate_text(text=text)
    assert_that(result, equal_to(Right(value=text)))


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("\N{LATIN SMALL LETTER Z WITH CARON}", id="Z WITH CARON, just below LONG S"),
        pytest.param("\N{LATIN SMALL LETTER B WITH STROKE}", id="B WITH STROKE, just above LONG S"),
        pytest.param(
            "\N{TURNED GREEK SMALL LETTER IOTA}", id="TURNED GREEK SMALL IOTA, just below KELVIN"
        ),
        pytest.param("\N{ANGSTROM SIGN}", id="ANGSTROM SIGN, just above KELVIN: folds to A RING"),
        pytest.param(
            "\N{ARMENIAN SMALL LIGATURE MEN NOW}", id="Armenian ligature: folds to Armenian"
        ),
        pytest.param(
            "\N{PARENTHESIZED LATIN SMALL LETTER Z}", id="PARENTHESIZED Z, just below CIRCLED A"
        ),
        pytest.param("\N{CIRCLED DIGIT ZERO}", id="CIRCLED DIGIT ZERO, just above CIRCLED SMALL Z"),
        pytest.param("\N{COPYLEFT SYMBOL}", id="COPYLEFT SYMBOL, just below SQUARED A"),
    ],
)
def test_validate_text_should_accept_neighbours_of_ascii_folding_homoglyphs(text: str) -> None:
    result = validate_text(text=text)
    assert_that(result, equal_to(Right(value=text)))


# Detected attacks: validate_text returns Left.


@pytest.mark.parametrize(
    ("text", "indexes"),
    [
        pytest.param("\N{LATIN SMALL LETTER LONG S}ecret", [0], id="LONG S"),
        pytest.param("\N{KELVIN SIGN}ey", [0], id="KELVIN SIGN"),
        pytest.param("o\N{LATIN SMALL LIGATURE FF}ice", [1], id="LIGATURE FF"),
        pytest.param("\N{LATIN SMALL LIGATURE FI}le", [0], id="LIGATURE FI"),
        pytest.param("\N{LATIN SMALL LIGATURE ST}op", [0], id="LIGATURE ST"),
        pytest.param("\N{CIRCLED LATIN CAPITAL LETTER A}dmin", [0], id="CIRCLED CAPITAL A"),
        pytest.param("ja\N{CIRCLED LATIN SMALL LETTER Z}z", [2], id="CIRCLED SMALL Z"),
        pytest.param("\N{SQUARED LATIN CAPITAL LETTER A}dmin", [0], id="SQUARED CAPITAL A"),
        pytest.param("ja\N{SQUARED LATIN CAPITAL LETTER Z}z", [2], id="SQUARED CAPITAL Z"),
        pytest.param(
            "\N{LATIN SMALL LETTER LONG S}ecret \N{LATIN SMALL LIGATURE FI}le",
            [0, 7],
            id="two in one text",
        ),
    ],
)
def test_validate_text_should_detect_ascii_folding_homoglyphs(
    text: str, indexes: list[int]
) -> None:
    expected = Left(
        value=[
            InjectionError(
                "ASCII folding homoglyphs detected",
                hits=[
                    ScanHit(index=index, char=text[index], codepoint=f"U+{ord(text[index]):04X}")
                    for index in indexes
                ],
            )
        ]
    )
    result = validate_text(text=text)
    assert_that(result, equal_to(expected))
