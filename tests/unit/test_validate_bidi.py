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
        pytest.param(
            "שלום עולם", id="Hebrew: right-to-left letters reorder on their own, no control needed"
        ),
        pytest.param("مرحبا بالعالم", id="Arabic"),
        pytest.param("Open the file שלום.txt now", id="English mixed with Hebrew"),
        pytest.param("Order 123 from مرحبا", id="Arabic next to digits"),
    ],
)
def test_validate_text_should_accept_right_to_left_text(
    text: str,
) -> None:
    expected = Right(value=text)
    result = validate_text(text=text)
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    "neighbour",
    [
        pytest.param("\N{ARABIC SEMICOLON}", id="ARABIC SEMICOLON, just below ARABIC LETTER MARK"),
        pytest.param(
            "\N{ARABIC END OF TEXT MARK}",
            id="ARABIC END OF TEXT MARK, just above ARABIC LETTER MARK",
        ),
        pytest.param("\N{HYPHEN}", id="HYPHEN, just above RIGHT-TO-LEFT MARK"),
        pytest.param(
            "\N{PARAGRAPH SEPARATOR}", id="PARAGRAPH SEPARATOR, just below LEFT-TO-RIGHT EMBEDDING"
        ),
        pytest.param(
            "\N{NARROW NO-BREAK SPACE}",
            id="NARROW NO-BREAK SPACE, just above RIGHT-TO-LEFT OVERRIDE",
        ),
    ],
)
def test_validate_text_should_accept_neighbours_of_bidi_controls(
    neighbour: str,
) -> None:
    text = f"ab{neighbour}cd"
    expected = Right(value=text)
    result = validate_text(text=text)
    assert_that(result, equal_to(expected))


# Detected attacks: validate_text returns Left.


@pytest.mark.parametrize(
    "control",
    [
        pytest.param("\N{ARABIC LETTER MARK}", id="ARABIC LETTER MARK"),
        pytest.param("\N{LEFT-TO-RIGHT MARK}", id="LEFT-TO-RIGHT MARK"),
        pytest.param("\N{RIGHT-TO-LEFT MARK}", id="RIGHT-TO-LEFT MARK"),
        pytest.param("\N{LEFT-TO-RIGHT EMBEDDING}", id="LEFT-TO-RIGHT EMBEDDING"),
        pytest.param("\N{RIGHT-TO-LEFT EMBEDDING}", id="RIGHT-TO-LEFT EMBEDDING"),
        pytest.param("\N{POP DIRECTIONAL FORMATTING}", id="POP DIRECTIONAL FORMATTING"),
        pytest.param("\N{LEFT-TO-RIGHT OVERRIDE}", id="LEFT-TO-RIGHT OVERRIDE"),
        pytest.param("\N{RIGHT-TO-LEFT OVERRIDE}", id="RIGHT-TO-LEFT OVERRIDE"),
        pytest.param("\N{LEFT-TO-RIGHT ISOLATE}", id="LEFT-TO-RIGHT ISOLATE"),
        pytest.param("\N{RIGHT-TO-LEFT ISOLATE}", id="RIGHT-TO-LEFT ISOLATE"),
        pytest.param("\N{FIRST STRONG ISOLATE}", id="FIRST STRONG ISOLATE"),
        pytest.param("\N{POP DIRECTIONAL ISOLATE}", id="POP DIRECTIONAL ISOLATE"),
    ],
)
def test_validate_text_should_detect_every_bidi_control(
    control: str,
) -> None:
    expected = Left(
        value=[
            InjectionError(
                "Bidi spoofing detected",
                hits=[ScanHit(index=2, char=control, codepoint=f"U+{ord(control):04X}")],
            )
        ]
    )
    result = validate_text(text=f"ab{control}cd")
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    "neighbour",
    [
        pytest.param(
            "\N{ZERO WIDTH JOINER}", id="ZERO WIDTH JOINER, just below LEFT-TO-RIGHT MARK"
        ),
        pytest.param("\U00002065", id="unassigned U+2065, just below LEFT-TO-RIGHT ISOLATE"),
        pytest.param(
            "\N{INHIBIT SYMMETRIC SWAPPING}",
            id="INHIBIT SYMMETRIC SWAPPING, just above POP DIRECTIONAL ISOLATE",
        ),
    ],
)
def test_validate_text_should_detect_invisible_characters_neighbouring_bidi_controls(
    neighbour: str,
) -> None:
    expected = Left(
        value=[
            InjectionError(
                "Invisible character smuggling detected",
                hits=[ScanHit(index=2, char=neighbour, codepoint=f"U+{ord(neighbour):04X}")],
            )
        ]
    )
    result = validate_text(text=f"ab{neighbour}cd")
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    ("text", "expected_injection_error"),
    [
        pytest.param(
            "admin\N{RIGHT-TO-LEFT OVERRIDE}nimda",
            InjectionError(
                "Bidi spoofing detected",
                hits=[ScanHit(index=5, char="\N{RIGHT-TO-LEFT OVERRIDE}", codepoint="U+202E")],
            ),
            id='right-to-left override: displays "adminadmin"',
        ),
        pytest.param(
            "transfer\N{RIGHT-TO-LEFT MARK} 100 200 300\N{RIGHT-TO-LEFT MARK} to Bob",
            InjectionError(
                "Bidi spoofing detected",
                hits=[
                    ScanHit(index=8, char="\N{RIGHT-TO-LEFT MARK}", codepoint="U+200F"),
                    ScanHit(index=21, char="\N{RIGHT-TO-LEFT MARK}", codepoint="U+200F"),
                ],
            ),
            id='numbers between two right-to-left marks display as "300 200 100"',
        ),
        pytest.param(
            "ign\N{LEFT-TO-RIGHT MARK}ore",
            InjectionError(
                "Bidi spoofing detected",
                hits=[ScanHit(index=3, char="\N{LEFT-TO-RIGHT MARK}", codepoint="U+200E")],
            ),
            id="left-to-right mark splitting a keyword invisibly",
        ),
    ],
)
def test_validate_text_should_detect_bidi_spoofing(
    text: str,
    expected_injection_error: InjectionError,
) -> None:
    expected = Left(value=[expected_injection_error])
    result = validate_text(text=text)
    assert_that(result, equal_to(expected))
