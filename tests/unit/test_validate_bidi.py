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
        "שלום עולם",  # Hebrew: right-to-left letters reorder on their own, no control needed
        "مرحبا بالعالم",  # Arabic
        "Open the file שלום.txt now",  # English mixed with Hebrew
        "Order 123 from مرحبا",  # Arabic next to digits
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
        "\u061b",  # ARABIC SEMICOLON, just below ARABIC LETTER MARK
        "\u061d",  # ARABIC END OF TEXT MARK, just above ARABIC LETTER MARK
        "\u2010",  # HYPHEN, just above RIGHT-TO-LEFT MARK
        "\u2029",  # PARAGRAPH SEPARATOR, just below LEFT-TO-RIGHT EMBEDDING
        "\u202f",  # NARROW NO-BREAK SPACE, just above RIGHT-TO-LEFT OVERRIDE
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
        "\u061c",  # ARABIC LETTER MARK
        "\u200e",  # LEFT-TO-RIGHT MARK
        "\u200f",  # RIGHT-TO-LEFT MARK
        "\u202a",  # LEFT-TO-RIGHT EMBEDDING
        "\u202b",  # RIGHT-TO-LEFT EMBEDDING
        "\u202c",  # POP DIRECTIONAL FORMATTING
        "\u202d",  # LEFT-TO-RIGHT OVERRIDE
        "\u202e",  # RIGHT-TO-LEFT OVERRIDE
        "\u2066",  # LEFT-TO-RIGHT ISOLATE
        "\u2067",  # RIGHT-TO-LEFT ISOLATE
        "\u2068",  # FIRST STRONG ISOLATE
        "\u2069",  # POP DIRECTIONAL ISOLATE
    ],
)
def test_validate_text_should_detect_every_bidi_control(
    control: str,
) -> None:
    expected = Left(
        value=InjectionError(
            "Bidi spoofing detected",
            hits=[ScanHit(index=2, char=control, codepoint=f"U+{ord(control):04X}")],
        )
    )
    result = validate_text(text=f"ab{control}cd")
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    "neighbour",
    [
        "\N{ZERO WIDTH JOINER}",  # just below LEFT-TO-RIGHT MARK
        "\U00002065",  # unassigned, just below LEFT-TO-RIGHT ISOLATE
        "\N{INHIBIT SYMMETRIC SWAPPING}",  # just above POP DIRECTIONAL ISOLATE
    ],
)
def test_validate_text_should_detect_invisible_characters_neighbouring_bidi_controls(
    neighbour: str,
) -> None:
    expected = Left(
        value=InjectionError(
            "Invisible character smuggling detected",
            hits=[ScanHit(index=2, char=neighbour, codepoint=f"U+{ord(neighbour):04X}")],
        )
    )
    result = validate_text(text=f"ab{neighbour}cd")
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    ("text", "expected_injection_error"),
    [
        (
            "admin\u202enimda",  # right-to-left override: displays "adminadmin"
            InjectionError(
                "Bidi spoofing detected",
                hits=[ScanHit(index=5, char="\u202e", codepoint="U+202E")],
            ),
        ),
        (
            # numbers between two right-to-left marks display as "300 200 100"
            "transfer\u200f 100 200 300\u200f to Bob",
            InjectionError(
                "Bidi spoofing detected",
                hits=[ScanHit(index=8, char="\u200f", codepoint="U+200F")],
            ),
        ),
        (
            "ign\u200eore",  # left-to-right mark splitting a keyword invisibly
            InjectionError(
                "Bidi spoofing detected",
                hits=[ScanHit(index=3, char="\u200e", codepoint="U+200E")],
            ),
        ),
    ],
)
def test_validate_text_should_detect_bidi_spoofing(
    text: str,
    expected_injection_error: InjectionError,
) -> None:
    expected = Left(value=expected_injection_error)
    result = validate_text(text=text)
    assert_that(result, equal_to(expected))
