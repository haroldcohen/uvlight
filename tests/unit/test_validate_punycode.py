import pytest
from hamcrest import assert_that, equal_to

from patdown.core.either import Left, Right
from patdown.core.injection_error import InjectionError
from patdown.core.scan_hit import ScanHit
from patdown.core.smuggling.invisible_characters import AllowLegitimateInvisibleCharacters
from patdown.core.validate import validate_text

# Accepted text: validate_text returns Right.


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("Visit xn--mnchen-3ya.de today", id="xn--mnchen-3ya decodes to muenchen"),
        pytest.param(
            "https://xn--80ak6aa92e.com",
            id="xn--80ak6aa92e decodes to all-Cyrillic text: whole-script confusables out of scope",
        ),
        pytest.param("fooxn--pypal-4ve", id="xn-- inside a word does not start a label"),
        pytest.param("fooXN--PYPAL-4VE", id="XN-- inside a word does not start a label"),
        pytest.param("foo-xn--pypal-4ve", id="xn-- after a hyphen does not start a label"),
        pytest.param("2xn--pypal-4ve", id="xn-- after a digit does not start a label"),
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
            "https://xn--pypal-4ve.com",
            8,
            "\N{CYRILLIC SMALL LETTER A}",
            "Cyrillic homoglyphs detected in a punycode label",
            id="xn--pypal-4ve decodes to paypal with a Cyrillic a",
        ),
        pytest.param(
            "https://xn--paypal-df0c.com",
            8,
            "\N{ZERO WIDTH SPACE}",
            "Invisible character smuggling detected in a punycode label",
            id="xn--paypal-df0c decodes to paypal with a ZERO WIDTH SPACE inside",
        ),
        pytest.param(
            "https://xn--abcd-wd7a.com",
            8,
            "\N{RIGHT-TO-LEFT OVERRIDE}",
            "Bidi spoofing detected in a punycode label",
            id="xn--abcd-wd7a decodes to abcd with a RIGHT-TO-LEFT OVERRIDE inside",
        ),
        pytest.param(
            "https://xn--mnchen-3ya.xn--pypal-4ve.com",
            23,
            "\N{CYRILLIC SMALL LETTER A}",
            "Cyrillic homoglyphs detected in a punycode label",
            id="a spoofed label after a clean one",
        ),
        pytest.param(
            "https://xn--xn--pypal-4ve-.com",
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
        value=InjectionError(
            error,
            hits=[ScanHit(index=index, char=char, codepoint=f"U+{ord(char):04X}")],
        )
    )
    result = validate_text(text=text)
    assert_that(result, equal_to(expected))


def test_validate_text_should_detect_spoofing_across_the_end_of_a_punycode_label() -> None:
    expected = Left(
        value=InjectionError(
            "Cyrillic homoglyphs detected in a punycode label",
            hits=[ScanHit(index=0, char="\N{CYRILLIC SMALL LETTER A}", codepoint="U+0430")],
        )
    )
    result = validate_text(text="xn--80ak6aa92e\N{LATIN SMALL LETTER E WITH ACUTE}")
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    ("text", "index", "char", "error"),
    [
        pytest.param(
            "\N{RIGHT-TO-LEFT OVERRIDE}abc xn--mnchen-3ya.de",
            0,
            "\N{RIGHT-TO-LEFT OVERRIDE}",
            "Bidi spoofing detected",
            id="a RIGHT-TO-LEFT OVERRIDE before xn--mnchen-3ya",
        ),
        pytest.param(
            "Visit xn--mnchen-3ya.de \N{RIGHT-TO-LEFT OVERRIDE}abc",
            24,
            "\N{RIGHT-TO-LEFT OVERRIDE}",
            "Bidi spoofing detected",
            id="a RIGHT-TO-LEFT OVERRIDE after xn--mnchen-3ya",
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
        value=InjectionError(
            error,
            hits=[ScanHit(index=index, char=char, codepoint=f"U+{ord(char):04X}")],
        )
    )
    result = validate_text(text=text)
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    ("text", "allowed", "index", "char"),
    [
        pytest.param(
            "xn--paypal-hk68a.com",
            AllowLegitimateInvisibleCharacters.LEADING_BOM,
            0,
            "\N{ZERO WIDTH NO-BREAK SPACE}",
            id="xn--paypal-hk68a decodes to paypal after a leading BOM",
        ),
        pytest.param(
            "Visit xn--mnchen-3ya.de, then xn--h6e5bb",
            AllowLegitimateInvisibleCharacters.MONGOLIAN_VARIATION_SELECTORS,
            30,
            "\N{MONGOLIAN FREE VARIATION SELECTOR ONE}",
            id="xn--h6e5bb decodes to Mongolian spelling, in a label after another label",
        ),
    ],
)
def test_validate_text_should_detect_invisible_characters_in_a_decoded_label_even_if_allowed(
    text: str, allowed: AllowLegitimateInvisibleCharacters, index: int, char: str
) -> None:
    expected = Left(
        value=InjectionError(
            "Invisible character smuggling detected in a punycode label",
            hits=[ScanHit(index=index, char=char, codepoint=f"U+{ord(char):04X}")],
        )
    )
    result = validate_text(text=text, allow={allowed})
    assert_that(result, equal_to(expected))


def test_validate_text_should_detect_an_invisible_character_before_a_label_hiding_another() -> None:
    expected = Left(
        value=InjectionError(
            "Invisible character smuggling detected",
            hits=[ScanHit(index=0, char="\N{ZERO WIDTH SPACE}", codepoint="U+200B")],
        )
    )
    result = validate_text(text="\N{ZERO WIDTH SPACE}xn--paypal-hk68a.com")
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    ("text", "index"),
    [
        pytest.param("xn--zz.com", 0, id="xn--zz ends in the middle of a code point"),
        pytest.param(
            "https://xn--99999a.com", 8, id="xn--99999a encodes a code point beyond Unicode"
        ),
    ],
)
def test_validate_text_should_detect_punycode_labels_that_do_not_decode(
    text: str, index: int
) -> None:
    expected = Left(
        value=InjectionError(
            "Punycode spoofing detected",
            hits=[ScanHit(index=index, char="x", codepoint="U+0078")],
        )
    )
    result = validate_text(text=text)
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    ("text", "index", "char"),
    [
        pytest.param(
            "Visit XN--MNCHEN-3YA.DE", 6, "X", id="XN--MNCHEN-3YA, a real domain in capitals"
        ),
        pytest.param("xn--mnchen-3yA.de", 0, "A", id="xn--mnchen-3yA, a capital after the prefix"),
        pytest.param("https://xN--pypal-4ve.com", 8, "N", id="xN--pypal-4ve, one capital"),
    ],
)
def test_validate_text_should_detect_punycode_labels_that_are_not_lowercase(
    text: str, index: int, char: str
) -> None:
    expected = Left(
        value=InjectionError(
            "Punycode spoofing detected",
            hits=[ScanHit(index=index, char=char, codepoint=f"U+{ord(char):04X}")],
        )
    )
    result = validate_text(text=text)
    assert_that(result, equal_to(expected))


def test_validate_text_should_detect_malformed_punycode_labels_inside_punycode_labels() -> None:
    expected = Left(
        value=InjectionError(
            "Punycode spoofing detected in a punycode label",
            hits=[ScanHit(index=8, char="x", codepoint="U+0078")],
        )
    )
    result = validate_text(text="https://xn--xn--zz-.com")
    assert_that(result, equal_to(expected))
