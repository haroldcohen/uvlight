import pytest
from hamcrest import assert_that, equal_to

from patdown.core.allow_legitimate_characters import AllowLegitimateCharacters
from patdown.core.either import Left, Right
from patdown.core.injection_error import InjectionError
from patdown.core.scan_hit import ScanHit
from patdown.core.smuggling.invisible_characters import AllowLegitimateInvisibleCharacters
from patdown.core.smuggling.variation_selectors import AllowLegitimateVariationSelectors
from patdown.core.spoofing.fullwidth import AllowLegitimateFullwidthLetters
from patdown.core.spoofing.math_letters import AllowLegitimateMathLetters
from patdown.core.validate import validate_text

# Accepted text: validate_text returns Right.


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("Visit xn--mnchen-3ya.invalid today", id="xn--mnchen-3ya decodes to muenchen"),
        pytest.param(
            "https://xn--80ak6aa92e.invalid",
            id="xn--80ak6aa92e decodes to all-Cyrillic text: whole-script confusables out of scope",
        ),
    ],
)
def test_validate_text_should_accept_clean_punycode_labels(
    text: str,
) -> None:
    expected = Right(value=text)
    result = validate_text(text=text)
    assert_that(result, equal_to(expected))


# Detected attacks: validate_text returns Left.


@pytest.mark.parametrize(
    ("text", "index", "char", "error"),
    [
        pytest.param(
            "https://xn--pypal-4ve.invalid",
            8,
            "\N{CYRILLIC SMALL LETTER A}",
            "Cyrillic homoglyphs detected in a punycode label",
            id="xn--pypal-4ve decodes to paypal with a Cyrillic a",
        ),
        pytest.param(
            "https://xn--mnchen-3ya.xn--pypal-4ve.invalid",
            23,
            "\N{CYRILLIC SMALL LETTER A}",
            "Cyrillic homoglyphs detected in a punycode label",
            id="a spoofed label after a clean one",
        ),
        pytest.param(
            "https://xn--xn--pypal-4ve-.invalid",
            8,
            "\N{CYRILLIC SMALL LETTER A}",
            "Cyrillic homoglyphs detected in a punycode label",
            id="xn--xn--pypal-4ve- decodes to the spoofed label xn--pypal-4ve",
        ),
    ],
)
def test_validate_text_should_detect_spoofing_in_decoded_punycode_labels(
    text: str, index: int, char: str, error: str
) -> None:
    expected = Left(
        value=[
            InjectionError(
                error,
                hits=[ScanHit(index=index, char=char, codepoint=f"U+{ord(char):04X}")],
            )
        ]
    )
    result = validate_text(text=text)
    assert_that(result, equal_to(expected))


def test_validate_text_should_detect_spoofing_across_the_end_of_a_punycode_label() -> None:
    expected = Left(
        value=[
            InjectionError(
                "Cyrillic homoglyphs detected in a punycode label",
                hits=[
                    ScanHit(index=0, char=char, codepoint=f"U+{ord(char):04X}")
                    for char in (
                        "\N{CYRILLIC SMALL LETTER A}",
                        "\N{CYRILLIC SMALL LETTER ER}",
                        "\N{CYRILLIC SMALL LETTER ER}",
                        "\N{CYRILLIC SMALL LETTER PALOCHKA}",
                        "\N{CYRILLIC SMALL LETTER IE}",
                    )
                ],
            )
        ]
    )
    result = validate_text(text="xn--80ak6aa92e\N{LATIN SMALL LETTER E WITH ACUTE}")
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    ("text", "index", "char", "error"),
    [
        pytest.param(
            "\N{RIGHT-TO-LEFT OVERRIDE}abc xn--mnchen-3ya.invalid",
            0,
            "\N{RIGHT-TO-LEFT OVERRIDE}",
            "Bidi spoofing detected",
            id="a RIGHT-TO-LEFT OVERRIDE before xn--mnchen-3ya",
        ),
        pytest.param(
            "Visit xn--mnchen-3ya.invalid \N{RIGHT-TO-LEFT OVERRIDE}abc",
            29,
            "\N{RIGHT-TO-LEFT OVERRIDE}",
            "Bidi spoofing detected",
            id="a RIGHT-TO-LEFT OVERRIDE after xn--mnchen-3ya",
        ),
        pytest.param(
            "Visit xn--mnchen-3ya.invalid \N{ZERO WIDTH SPACE}abc",
            29,
            "\N{ZERO WIDTH SPACE}",
            "Invisible character smuggling detected",
            id="a ZERO WIDTH SPACE after xn--mnchen-3ya",
        ),
        pytest.param(
            "xn--mnchen-3ya\N{CYRILLIC SMALL LETTER A}",
            14,
            "\N{CYRILLIC SMALL LETTER A}",
            "Cyrillic homoglyphs detected",
            id="a Cyrillic a right after xn--mnchen-3ya",
        ),
    ],
)
def test_validate_text_should_detect_attacks_around_a_punycode_label_where_they_are_in_the_text(
    text: str, index: int, char: str, error: str
) -> None:
    expected = Left(
        value=[
            InjectionError(
                error,
                hits=[ScanHit(index=index, char=char, codepoint=f"U+{ord(char):04X}")],
            )
        ]
    )
    result = validate_text(text=text)
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    ("text", "allowed", "index", "char"),
    [
        pytest.param(
            "xn--paypal-hk68a.invalid",
            AllowLegitimateInvisibleCharacters.LEADING_BOM,
            0,
            "\N{ZERO WIDTH NO-BREAK SPACE}",
            id="xn--paypal-hk68a decodes to paypal after a leading BOM",
        ),
        pytest.param(
            "Visit xn--mnchen-3ya.invalid, then xn--h6e5bb",
            AllowLegitimateVariationSelectors.MONGOLIAN,
            35,
            "\N{MONGOLIAN FREE VARIATION SELECTOR ONE}",
            id="xn--h6e5bb decodes to Mongolian spelling, in a label after another label",
        ),
        pytest.param(
            "xn--mi7c3a2a.invalid",
            AllowLegitimateFullwidthLetters.FULLWIDTH,
            0,
            "\N{FULLWIDTH LATIN SMALL LETTER P}",
            id="xn--mi7c3a2a decodes to pay in fullwidth letters",
        ),
        pytest.param(
            "xn--gz1h3a2a.invalid",
            AllowLegitimateMathLetters.MATH,
            0,
            "\N{MATHEMATICAL BOLD SMALL P}",
            id="xn--gz1h3a2a decodes to pay in bold math letters",
        ),
    ],
)
def test_validate_text_should_detect_characters_in_a_decoded_label_even_if_allowed(
    text: str, allowed: AllowLegitimateCharacters, index: int, char: str
) -> None:
    expected = Left(
        value=[
            InjectionError(
                "Malformed punycode detected",
                hits=[ScanHit(index=index, char=char, codepoint=f"U+{ord(char):04X}")],
            )
        ]
    )
    result = validate_text(text=text, allow={allowed})
    assert_that(result, equal_to(expected))


def test_validate_text_should_detect_homoglyphs_in_and_out_of_a_punycode_label_apart() -> None:
    expected = Left(
        value=[
            InjectionError(
                "Cyrillic homoglyphs detected",
                hits=[ScanHit(index=1, char="\N{CYRILLIC SMALL LETTER A}", codepoint="U+0430")],
            ),
            InjectionError(
                "Cyrillic homoglyphs detected in a punycode label",
                hits=[ScanHit(index=7, char="\N{CYRILLIC SMALL LETTER A}", codepoint="U+0430")],
            ),
        ]
    )
    result = validate_text(text="p\N{CYRILLIC SMALL LETTER A}ypal xn--pypal-4ve.invalid")
    assert_that(result, equal_to(expected))


def test_validate_text_should_detect_broken_punycode_labels_and_keep_scanning() -> None:
    expected = Left(
        value=[
            InjectionError(
                "Malformed punycode detected",
                hits=[
                    ScanHit(index=0, char="x", codepoint="U+0078"),
                    ScanHit(index=7, char="x", codepoint="U+0078"),
                ],
            ),
            InjectionError(
                "Cyrillic homoglyphs detected",
                hits=[ScanHit(index=19, char="\N{CYRILLIC SMALL LETTER A}", codepoint="U+0430")],
            ),
        ]
    )
    result = validate_text(text="xn--zz xn--99999a p\N{CYRILLIC SMALL LETTER A}ypal")
    assert_that(result, equal_to(expected))
