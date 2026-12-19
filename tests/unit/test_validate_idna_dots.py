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
        pytest.param("evil.invalid", id="ASCII full stop"),
        pytest.param(
            "\N{CJK UNIFIED IDEOGRAPH-4F60}\N{CJK UNIFIED IDEOGRAPH-597D}\N{IDEOGRAPHIC FULL STOP}"
            "\N{CJK UNIFIED IDEOGRAPH-4E16}\N{CJK UNIFIED IDEOGRAPH-754C}",
            id="IDEOGRAPHIC FULL STOP between Chinese sentences",
        ),
        pytest.param(
            "\N{CJK UNIFIED IDEOGRAPH-65E5}\N{CJK UNIFIED IDEOGRAPH-672C}\N{IDEOGRAPHIC FULL STOP}",
            id="IDEOGRAPHIC FULL STOP at the end of the text",
        ),
        pytest.param(
            "\N{CJK UNIFIED IDEOGRAPH-4F60}\N{CJK UNIFIED IDEOGRAPH-597D}\N{IDEOGRAPHIC FULL STOP}"
            " Hello",
            id="IDEOGRAPHIC FULL STOP before a space",
        ),
        pytest.param(
            "\N{IDEOGRAPHIC FULL STOP}invalid", id="IDEOGRAPHIC FULL STOP with no label before"
        ),
        pytest.param(
            "evil\N{IDEOGRAPHIC FULL STOP}-invalid", id="IDEOGRAPHIC FULL STOP before a hyphen"
        ),
        pytest.param(
            "\N{LEFT CORNER BRACKET}\N{CJK UNIFIED IDEOGRAPH-4E1C}\N{CJK UNIFIED IDEOGRAPH-4EAC}"
            "\N{RIGHT CORNER BRACKET}\N{IDEOGRAPHIC FULL STOP}Tokyo",
            id="IDEOGRAPHIC FULL STOP after a closing bracket",
        ),
        pytest.param(
            "evil \N{IDEOGRAPHIC FULL STOP}invalid", id="IDEOGRAPHIC FULL STOP after a space"
        ),
    ],
)
def test_validate_text_should_accept_clean_full_stops(text: str) -> None:
    result = validate_text(text=text)
    assert_that(result, equal_to(Right(value=text)))


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("evil\N{IDEOGRAPHIC COMMA}invalid", id="IDEOGRAPHIC COMMA, below U+3002"),
        pytest.param("evil\N{DITTO MARK}invalid", id="DITTO MARK, above U+3002"),
        pytest.param(
            "evil\N{FULLWIDTH HYPHEN-MINUS}invalid", id="FULLWIDTH HYPHEN-MINUS, below U+FF0E"
        ),
        pytest.param("evil\N{FULLWIDTH SOLIDUS}invalid", id="FULLWIDTH SOLIDUS, above U+FF0E"),
        pytest.param(
            "evil\N{FULLWIDTH RIGHT WHITE PARENTHESIS}invalid",
            id="FULLWIDTH RIGHT WHITE PARENTHESIS, below U+FF61",
        ),
        pytest.param(
            "evil\N{HALFWIDTH LEFT CORNER BRACKET}invalid",
            id="HALFWIDTH LEFT CORNER BRACKET, above U+FF61",
        ),
        pytest.param(
            "evil\N{SMALL FULL STOP}invalid", id="SMALL FULL STOP: IDNA rejects it, no dot"
        ),
        pytest.param("evil\N{ONE DOT LEADER}invalid", id="ONE DOT LEADER: IDNA rejects it, no dot"),
    ],
)
def test_validate_text_should_accept_neighbours_of_idna_dots(text: str) -> None:
    result = validate_text(text=text)
    assert_that(result, equal_to(Right(value=text)))


# Detected attacks: validate_text returns Left.


@pytest.mark.parametrize(
    ("text", "indexes"),
    [
        pytest.param("evil\N{IDEOGRAPHIC FULL STOP}invalid", [4], id="IDEOGRAPHIC FULL STOP"),
        pytest.param("evil\N{FULLWIDTH FULL STOP}invalid", [4], id="FULLWIDTH FULL STOP"),
        pytest.param(
            "evil\N{HALFWIDTH IDEOGRAPHIC FULL STOP}invalid",
            [4],
            id="HALFWIDTH IDEOGRAPHIC FULL STOP",
        ),
        pytest.param(
            "192\N{HALFWIDTH IDEOGRAPHIC FULL STOP}168\N{HALFWIDTH IDEOGRAPHIC FULL STOP}0"
            "\N{HALFWIDTH IDEOGRAPHIC FULL STOP}1",
            [3, 7, 9],
            id="every dot of an IP address",
        ),
        pytest.param(
            "m\N{LATIN SMALL LETTER U WITH DIAERESIS}nchen\N{FULLWIDTH FULL STOP}invalid",
            [7],
            id="after a Unicode label",
        ),
        pytest.param(
            "\N{CJK UNIFIED IDEOGRAPH-4F8B}\N{IDEOGRAPHIC FULL STOP}invalid",
            [1],
            id="after a Han label, before an ASCII label",
        ),
    ],
)
def test_validate_text_should_detect_idna_dot_homoglyphs(text: str, indexes: list[int]) -> None:
    expected = Left(
        value=[
            InjectionError(
                "IDNA dot homoglyphs detected",
                hits=[
                    ScanHit(index=index, char=text[index], codepoint=f"U+{ord(text[index]):04X}")
                    for index in indexes
                ],
            )
        ]
    )
    result = validate_text(text=text)
    assert_that(result, equal_to(expected))


def test_validate_text_should_detect_an_idna_dot_after_a_punycode_label() -> None:
    expected = Left(
        value=[
            InjectionError(
                "IDNA dot homoglyphs detected",
                hits=[ScanHit(index=14, char="\N{IDEOGRAPHIC FULL STOP}", codepoint="U+3002")],
            )
        ]
    )
    result = validate_text(text="xn--mnchen-3ya\N{IDEOGRAPHIC FULL STOP}invalid")
    assert_that(result, equal_to(expected))
