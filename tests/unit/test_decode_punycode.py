import pytest
from hamcrest import assert_that, equal_to

from patdown.core.decoded_text import DecodedLabel, DecodedText
from patdown.core.either import Left, Right
from patdown.core.encoding_based.punycode import decode_punycode
from patdown.core.injection_error import InjectionError
from patdown.core.scan_hit import ScanHit

# Accepted text: decode_punycode returns Right.


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("Visit example.com", id="no xn-- at all"),
        pytest.param("fooxn--pypal-4ve", id="xn-- inside a word does not start a label"),
        pytest.param("fooXN--PYPAL-4VE", id="XN-- inside a word does not start a label"),
        pytest.param("foo-xn--pypal-4ve", id="xn-- after a hyphen does not start a label"),
        pytest.param("2xn--pypal-4ve", id="xn-- after a digit does not start a label"),
    ],
)
def test_decode_punycode_should_accept_text_without_labels_unchanged(text: str) -> None:
    expected = Right(value=DecodedText(original=text, text=text, labels=()))
    result = decode_punycode(text)
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    ("text", "decoded", "labels"),
    [
        pytest.param(
            "Visit xn--mnchen-3ya.de today",
            "Visit m\N{LATIN SMALL LETTER U WITH DIAERESIS}nchen.de today",
            (DecodedLabel(original=range(6, 20), decoded=range(6, 13)),),
            id="xn--mnchen-3ya decodes to muenchen",
        ),
        pytest.param(
            "xn--mnchen-3ya.xn--pypal-4ve.com",
            "m\N{LATIN SMALL LETTER U WITH DIAERESIS}nchen.p\N{CYRILLIC SMALL LETTER A}ypal.com",
            (
                DecodedLabel(original=range(14), decoded=range(7)),
                DecodedLabel(original=range(15, 28), decoded=range(8, 14)),
            ),
            id="a second label after one that decodes shorter",
        ),
        pytest.param(
            "xn--xn--pypal-4ve-.com",
            "p\N{CYRILLIC SMALL LETTER A}ypal.com",
            (DecodedLabel(original=range(18), decoded=range(6)),),
            id="xn--xn--pypal-4ve- decodes to the label xn--pypal-4ve, decoded too",
        ),
    ],
)
def test_decode_punycode_should_accept_labels_decoded_where_they_are(
    text: str, decoded: str, labels: tuple[DecodedLabel, ...]
) -> None:
    expected = Right(value=DecodedText(original=text, text=decoded, labels=labels))
    result = decode_punycode(text)
    assert_that(result, equal_to(expected))


# Detected attacks: decode_punycode returns Left.


@pytest.mark.parametrize(
    ("text", "index"),
    [
        pytest.param("xn--zz.com", 0, id="xn--zz ends in the middle of a code point"),
        pytest.param(
            "https://xn--99999a.com", 8, id="xn--99999a encodes a code point beyond Unicode"
        ),
    ],
)
def test_decode_punycode_should_detect_labels_that_do_not_decode(text: str, index: int) -> None:
    expected = Left(
        value=InjectionError(
            "Punycode spoofing detected",
            hits=[ScanHit(index=index, char="x", codepoint="U+0078")],
        )
    )
    result = decode_punycode(text)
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
def test_decode_punycode_should_detect_labels_that_are_not_lowercase(
    text: str, index: int, char: str
) -> None:
    expected = Left(
        value=InjectionError(
            "Punycode spoofing detected",
            hits=[ScanHit(index=index, char=char, codepoint=f"U+{ord(char):04X}")],
        )
    )
    result = decode_punycode(text)
    assert_that(result, equal_to(expected))


def test_decode_punycode_should_detect_malformed_labels_inside_labels() -> None:
    expected = Left(
        value=InjectionError(
            "Punycode spoofing detected in a punycode label",
            hits=[ScanHit(index=8, char="x", codepoint="U+0078")],
        )
    )
    result = decode_punycode("https://xn--xn--zz-.com")
    assert_that(result, equal_to(expected))
