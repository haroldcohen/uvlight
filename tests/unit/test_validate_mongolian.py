import pytest
from hamcrest import assert_that, equal_to

from patdown.core.either import Left, Right
from patdown.core.injection_error import InjectionError
from patdown.core.scan_hit import ScanHit
from patdown.core.smuggling.invisible_characters import AllowLegitimateInvisibleCharacters
from patdown.core.smuggling.variation_selectors import AllowLegitimateVariationSelectors
from patdown.core.validate import validate_text

MONGOLIAN_A = "\N{MONGOLIAN LETTER A}"
MONGOLIAN_NA = "\N{MONGOLIAN LETTER NA}"
MONGOLIAN_ONE = "\N{MONGOLIAN DIGIT ONE}"
FVS1 = "\N{MONGOLIAN FREE VARIATION SELECTOR ONE}"
MVS = "\N{MONGOLIAN VOWEL SEPARATOR}"
ALLOW_MONGOLIAN_SELECTORS = {AllowLegitimateVariationSelectors.MONGOLIAN}
ALLOW_MONGOLIAN_VOWEL_SEPARATOR = {AllowLegitimateInvisibleCharacters.MONGOLIAN_VOWEL_SEPARATOR}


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
    ],
)
def test_validate_text_should_accept_mongolian_variation_selectors_if_allowed(
    text: str,
) -> None:
    result = validate_text(text=text, allow=ALLOW_MONGOLIAN_SELECTORS)
    assert_that(result, equal_to(Right(value=text)))


def test_validate_text_should_accept_a_mongolian_vowel_separator_if_allowed() -> None:
    text = f"{MONGOLIAN_NA}{MVS}{MONGOLIAN_A}"
    result = validate_text(text=text, allow=ALLOW_MONGOLIAN_VOWEL_SEPARATOR)
    assert_that(result, equal_to(Right(value=text)))


def test_validate_text_should_accept_a_leading_bom_and_mongolian_selectors_if_allowed() -> None:
    text = f"\N{ZERO WIDTH NO-BREAK SPACE}{MONGOLIAN_A}{FVS1}"
    allow = {
        AllowLegitimateInvisibleCharacters.LEADING_BOM,
        AllowLegitimateVariationSelectors.MONGOLIAN,
    }
    result = validate_text(text=text, allow=allow)
    assert_that(result, equal_to(Right(value=text)))


# Detected attacks: validate_text returns Left.


@pytest.mark.parametrize(
    ("text", "allowed", "error"),
    [
        pytest.param(
            f"{MONGOLIAN_A}{FVS1}",
            set(),
            "Variation selector smuggling detected",
            id="free variation selector one, nothing allowed",
        ),
        pytest.param(
            f"{MONGOLIAN_A}\N{MONGOLIAN FREE VARIATION SELECTOR TWO}",
            set(),
            "Variation selector smuggling detected",
            id="free variation selector two, nothing allowed",
        ),
        pytest.param(
            f"{MONGOLIAN_A}\N{MONGOLIAN FREE VARIATION SELECTOR THREE}",
            set(),
            "Variation selector smuggling detected",
            id="free variation selector three, nothing allowed",
        ),
        pytest.param(
            f"{MONGOLIAN_A}\N{MONGOLIAN FREE VARIATION SELECTOR FOUR}",
            set(),
            "Variation selector smuggling detected",
            id="free variation selector four, nothing allowed",
        ),
        pytest.param(
            f"{MONGOLIAN_A}{FVS1}",
            ALLOW_MONGOLIAN_VOWEL_SEPARATOR,
            "Variation selector smuggling detected",
            id="free variation selector, only the vowel separator allowed",
        ),
        pytest.param(
            f"{MONGOLIAN_NA}{MVS}{MONGOLIAN_A}",
            set(),
            "Invisible character smuggling detected",
            id="vowel separator, nothing allowed",
        ),
        pytest.param(
            f"{MONGOLIAN_NA}{MVS}{MONGOLIAN_A}",
            ALLOW_MONGOLIAN_SELECTORS,
            "Invisible character smuggling detected",
            id="vowel separator, only the free variation selectors allowed",
        ),
    ],
)
def test_validate_text_should_detect_mongolian_selectors_unless_allowed(
    text: str,
    allowed: set[AllowLegitimateInvisibleCharacters | AllowLegitimateVariationSelectors],
    error: str,
) -> None:
    expected = Left(
        value=[
            InjectionError(
                error,
                hits=[ScanHit(index=1, char=text[1], codepoint=f"U+{ord(text[1]):04X}")],
            )
        ]
    )
    result = validate_text(text=text, allow=allowed)
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    "text",
    [
        pytest.param(f"a{FVS1}", id="free variation selector after a Latin letter"),
        pytest.param(
            f"{MONGOLIAN_ONE}{FVS1}", id="free variation selector after a Mongolian digit"
        ),
    ],
)
def test_validate_text_should_detect_misplaced_mongolian_variation_selectors(
    text: str,
) -> None:
    expected = Left(
        value=[
            InjectionError(
                "Variation selector smuggling detected",
                hits=[ScanHit(index=1, char=FVS1, codepoint="U+180B")],
            )
        ]
    )
    result = validate_text(text=text, allow=ALLOW_MONGOLIAN_SELECTORS)
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    "text",
    [
        pytest.param(f"{MONGOLIAN_NA}{MVS}", id="vowel separator with nothing after"),
        pytest.param(f"a{MVS}{MONGOLIAN_A}", id="vowel separator after a Latin letter"),
        pytest.param(f"{MONGOLIAN_NA}{MVS}a", id="vowel separator before a Latin letter"),
        pytest.param(
            f"{MONGOLIAN_ONE}{MVS}{MONGOLIAN_A}", id="vowel separator after a Mongolian digit"
        ),
        pytest.param(
            f"{MONGOLIAN_NA}{MVS}{MONGOLIAN_ONE}", id="vowel separator before a Mongolian digit"
        ),
    ],
)
def test_validate_text_should_detect_a_misplaced_mongolian_vowel_separator(
    text: str,
) -> None:
    expected = Left(
        value=[
            InjectionError(
                "Invisible character smuggling detected",
                hits=[ScanHit(index=1, char=MVS, codepoint="U+180E")],
            )
        ]
    )
    result = validate_text(text=text, allow=ALLOW_MONGOLIAN_VOWEL_SEPARATOR)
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
    result = validate_text(text=text, allow=ALLOW_MONGOLIAN_SELECTORS)
    assert_that(result, equal_to(expected))
