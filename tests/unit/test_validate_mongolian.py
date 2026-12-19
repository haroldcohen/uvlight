import pytest
from hamcrest import assert_that, equal_to

from patdown.core.either import Left, Right
from patdown.core.injection_error import InjectionError
from patdown.core.scan_hit import ScanHit
from patdown.core.smuggling.invisible_characters import AllowLegitimateInvisibleCharacters
from patdown.core.validate import validate_text

MONGOLIAN_A = "\N{MONGOLIAN LETTER A}"
MONGOLIAN_NA = "\N{MONGOLIAN LETTER NA}"
MONGOLIAN_ONE = "\N{MONGOLIAN DIGIT ONE}"
FVS1 = "\N{MONGOLIAN FREE VARIATION SELECTOR ONE}"
MVS = "\N{MONGOLIAN VOWEL SEPARATOR}"
ALLOW_MONGOLIAN = {AllowLegitimateInvisibleCharacters.MONGOLIAN_VARIATION_SELECTORS}


# Accepted text: validate_text returns Right.


@pytest.mark.parametrize(
    "text",
    [
        pytest.param(f"{MONGOLIAN_A}{FVS1}", id="Mongolian A with free variation selector one"),
        pytest.param(
            f"{MONGOLIAN_A}\N{MONGOLIAN FREE VARIATION SELECTOR TWO}",
            id="Mongolian A with free variation selector two",
        ),
        pytest.param(
            f"{MONGOLIAN_A}\N{MONGOLIAN FREE VARIATION SELECTOR THREE}",
            id="Mongolian A with free variation selector three",
        ),
        pytest.param(
            f"{MONGOLIAN_A}\N{MONGOLIAN FREE VARIATION SELECTOR FOUR}",
            id="Mongolian A with free variation selector four",
        ),
        pytest.param(
            f"{MONGOLIAN_NA}{MVS}{MONGOLIAN_A}", id="Mongolian vowel separator before a final A"
        ),
    ],
)
def test_validate_text_should_accept_mongolian_variation_selectors_if_allowed(
    text: str,
) -> None:
    result = validate_text(text=text, allow=ALLOW_MONGOLIAN)
    assert_that(result, equal_to(Right(value=text)))


def test_validate_text_should_accept_a_bom_and_mongolian_selectors_if_both_are_allowed() -> None:
    text = f"\N{ZERO WIDTH NO-BREAK SPACE}{MONGOLIAN_A}{FVS1}"
    allow = {
        AllowLegitimateInvisibleCharacters.LEADING_BOM
        | AllowLegitimateInvisibleCharacters.MONGOLIAN_VARIATION_SELECTORS
    }
    result = validate_text(text=text, allow=allow)
    assert_that(result, equal_to(Right(value=text)))


# Detected attacks: validate_text returns Left.


@pytest.mark.parametrize(
    ("text", "index"),
    [
        pytest.param(
            "\N{MONGOLIAN LETTER A}\N{MONGOLIAN FREE VARIATION SELECTOR ONE}",
            1,
            id="Mongolian free variation selector",
        ),
        pytest.param(
            "\N{MONGOLIAN LETTER NA}\N{MONGOLIAN VOWEL SEPARATOR}\N{MONGOLIAN LETTER A}",
            1,
            id="Mongolian vowel separator",
        ),
    ],
)
def test_validate_text_should_detect_mongolian_selectors_unless_allowed(
    text: str,
    index: int,
) -> None:
    char = text[index]
    expected = Left(
        value=[
            InjectionError(
                "Invisible character smuggling detected",
                hits=[ScanHit(index=index, char=char, codepoint=f"U+{ord(char):04X}")],
            )
        ]
    )
    result = validate_text(text=text)
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    ("text", "index"),
    [
        pytest.param(f"a{FVS1}", 1, id="free variation selector after a Latin letter"),
        pytest.param(
            f"{MONGOLIAN_ONE}{FVS1}", 1, id="free variation selector after a Mongolian digit"
        ),
        pytest.param(f"{MONGOLIAN_NA}{MVS}", 1, id="vowel separator with nothing after"),
        pytest.param(f"a{MVS}{MONGOLIAN_A}", 1, id="vowel separator after a Latin letter"),
        pytest.param(f"{MONGOLIAN_NA}{MVS}a", 1, id="vowel separator before a Latin letter"),
        pytest.param(
            f"{MONGOLIAN_ONE}{MVS}{MONGOLIAN_A}", 1, id="vowel separator after a Mongolian digit"
        ),
        pytest.param(
            f"{MONGOLIAN_NA}{MVS}{MONGOLIAN_ONE}", 1, id="vowel separator before a Mongolian digit"
        ),
    ],
)
def test_validate_text_should_detect_misplaced_mongolian_variation_selectors(
    text: str,
    index: int,
) -> None:
    char = text[index]
    expected = Left(
        value=[
            InjectionError(
                "Invisible character smuggling detected",
                hits=[ScanHit(index=index, char=char, codepoint=f"U+{ord(char):04X}")],
            )
        ]
    )
    result = validate_text(text=text, allow=ALLOW_MONGOLIAN)
    assert_that(result, equal_to(expected))


def test_validate_text_should_detect_two_mongolian_variation_selectors_in_a_row() -> None:
    text = f"{MONGOLIAN_A}{FVS1}\N{MONGOLIAN FREE VARIATION SELECTOR TWO}"
    expected = Left(
        value=[
            InjectionError(
                "Variation selector smuggling detected",
                hits=[ScanHit(index=1, char=FVS1, codepoint="U+180B")],
            )
        ]
    )
    result = validate_text(text=text, allow=ALLOW_MONGOLIAN)
    assert_that(result, equal_to(expected))
