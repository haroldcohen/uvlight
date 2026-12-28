import pytest
from hamcrest import assert_that, equal_to

from patdown.core.detection.encoding.decoded_text import DecodedLabel, DecodedText
from patdown.core.detection.encoding.punycode import decode_punycode
from patdown.core.scan_hit import ScanHit

# Accepted text: decode_punycode finds no broken label.


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("Visit example.invalid", id="no xn-- at all"),
        pytest.param("fooxn--pypal-4ve", id="xn-- inside a word does not start a label"),
        pytest.param("fooXN--PYPAL-4VE", id="XN-- inside a word does not start a label"),
        pytest.param("foo-xn--pypal-4ve", id="xn-- after a hyphen does not start a label"),
        pytest.param("2xn--pypal-4ve", id="xn-- after a digit does not start a label"),
    ],
)
def test_decode_punycode_should_accept_text_without_labels_unchanged(text: str) -> None:
    expected = DecodedText(original=text, text=text, labels=())
    result = decode_punycode(text)
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    ("text", "decoded", "labels"),
    [
        pytest.param(
            "Visit xn--mnchen-3ya.invalid today",
            "Visit m\N{LATIN SMALL LETTER U WITH DIAERESIS}nchen.invalid today",
            (DecodedLabel(original=range(6, 20), decoded=range(6, 13)),),
            id="xn--mnchen-3ya decodes to muenchen",
        ),
        pytest.param(
            "xn--mnchen-3ya\N{KELVIN SIGN}",
            "m\N{LATIN SMALL LETTER U WITH DIAERESIS}nchen\N{KELVIN SIGN}",
            (DecodedLabel(original=range(14), decoded=range(7)),),
            id="a label ends before a KELVIN SIGN",
        ),
        pytest.param(
            "xn--mnchen-3ya.xn--pypal-4ve.invalid",
            "m\N{LATIN SMALL LETTER U WITH DIAERESIS}nchen."
            "p\N{CYRILLIC SMALL LETTER A}ypal.invalid",
            (
                DecodedLabel(original=range(14), decoded=range(7)),
                DecodedLabel(original=range(15, 28), decoded=range(8, 14)),
            ),
            id="a second label after one that decodes shorter",
        ),
        pytest.param(
            "xn--xn--pypal-4ve-.invalid",
            "p\N{CYRILLIC SMALL LETTER A}ypal.invalid",
            (DecodedLabel(original=range(18), decoded=range(6)),),
            id="xn--xn--pypal-4ve- decodes to the label xn--pypal-4ve, decoded too",
        ),
        pytest.param(
            "xn--kxae4bpq",
            "\N{GREEK SMALL LETTER SIGMA}\N{GREEK SMALL LETTER OMICRON}\N{GREEK SMALL LETTER PHI}"
            "\N{GREEK SMALL LETTER IOTA WITH TONOS}\N{GREEK SMALL LETTER ALPHA}",
            (DecodedLabel(original=range(12), decoded=range(5)),),
            id="xn--kxae4bpq decodes to Greek with a medial sigma",
        ),
        pytest.param(
            "xn--5db1ce",
            "שבת",
            (DecodedLabel(original=range(10), decoded=range(3)),),
            id="xn--5db1ce decodes to Hebrew: right-to-left from start to end",
        ),
        pytest.param(
            "xn--1-1hc5ef",
            "שבת1",
            (DecodedLabel(original=range(12), decoded=range(4)),),
            id="xn--1-1hc5ef: a right-to-left label may end on a European digit",
        ),
        pytest.param(
            "xn--5db1ce09b",
            "שבת\N{ARABIC-INDIC DIGIT ONE}",
            (DecodedLabel(original=range(13), decoded=range(4)),),
            id="xn--5db1ce09b: a right-to-left label may end on an Arabic-Indic digit",
        ),
        pytest.param(
            "xn--mgbbop3h",
            "مرحبا",
            (DecodedLabel(original=range(12), decoded=range(5)),),
            id="xn--mgbbop3h decodes to Arabic",
        ),
        pytest.param(
            "xn--mgbbop3htb",
            "مرحباً",
            (DecodedLabel(original=range(14), decoded=range(6)),),
            id="xn--mgbbop3htb: a mark may follow the last letter",
        ),
        pytest.param(
            "xn----1hct1a6ccf",
            "שבת-שמח",
            (DecodedLabel(original=range(16), decoded=range(7)),),
            id="xn----1hct1a6ccf: a hyphen inside a right-to-left label",
        ),
        pytest.param(
            "xn--1abc-3ra",
            "1abc\N{LATIN SMALL LETTER U WITH DIAERESIS}",
            (DecodedLabel(original=range(12), decoded=range(5)),),
            id="xn--1abc-3ra: left-to-right labels are not checked",
        ),
        pytest.param(
            "xn--ufb7cbbc0ad1ae8qf",
            "مرحبا\N{ARABIC COMMA}مرحبا",
            (DecodedLabel(original=range(21), decoded=range(11)),),
            id="xn--ufb7cbbc0ad1ae8qf: an ARABIC COMMA (CS) inside a right-to-left label",
        ),
        pytest.param(
            "xn--1-ymcctt3j7k",
            "مرحبا\N{ARABIC PERCENT SIGN}1",
            (DecodedLabel(original=range(16), decoded=range(7)),),
            id="xn--1-ymcctt3j7k: an ARABIC PERCENT SIGN (ET) inside a right-to-left label",
        ),
        pytest.param(
            "xn--wfb3cbbc0ad1ae8qf",
            "مرحبا\N{ARABIC POETIC VERSE SIGN}مرحبا",
            (DecodedLabel(original=range(21), decoded=range(11)),),
            id="xn--wfb3cbbc0ad1ae8qf: an ARABIC POETIC VERSE SIGN (ON) in a right-to-left label",
        ),
        pytest.param(
            "xn--a53ybcg",
            "שב\N{PADDING CHARACTER}ת",
            (DecodedLabel(original=range(11), decoded=range(4)),),
            id="xn--a53ybcg: a C1 control (BN) passes the Bidi Rule, the control check takes it",
        ),
    ],
)
def test_decode_punycode_should_accept_labels_decoded_where_they_are(
    text: str, decoded: str, labels: tuple[DecodedLabel, ...]
) -> None:
    expected = DecodedText(original=text, text=decoded, labels=labels)
    result = decode_punycode(text)
    assert_that(result, equal_to(expected))


# Detected attacks: decode_punycode reports each broken label, leaves it as it is
# and decodes the rest.


@pytest.mark.parametrize(
    ("text", "index"),
    [
        pytest.param("xn--zz.invalid", 0, id="xn--zz ends in the middle of a code point"),
        pytest.param(
            "https://xn--99999a.invalid", 8, id="xn--99999a encodes a code point beyond Unicode"
        ),
    ],
)
def test_decode_punycode_should_detect_labels_that_do_not_decode(text: str, index: int) -> None:
    expected = DecodedText(
        original=text,
        text=text,
        labels=(),
        broken_labels=(ScanHit(index=index, char="x", codepoint="U+0078"),),
    )
    result = decode_punycode(text)
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    ("text", "index", "char"),
    [
        pytest.param(
            "Visit XN--MNCHEN-3YA.INVALID", 6, "X", id="XN--MNCHEN-3YA, a real domain in capitals"
        ),
        pytest.param(
            "xn--mnchen-3yA.invalid", 0, "A", id="xn--mnchen-3yA, a capital after the prefix"
        ),
        pytest.param("https://xN--pypal-4ve.invalid", 8, "N", id="xN--pypal-4ve, one capital"),
    ],
)
def test_decode_punycode_should_detect_labels_that_are_not_lowercase(
    text: str, index: int, char: str
) -> None:
    expected = DecodedText(
        original=text,
        text=text,
        labels=(),
        broken_labels=(ScanHit(index=index, char=char, codepoint=f"U+{ord(char):04X}"),),
    )
    result = decode_punycode(text)
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    ("text", "index", "char"),
    [
        pytest.param(
            "xn--paypal-hk68a.invalid",
            0,
            "\N{ZERO WIDTH NO-BREAK SPACE}",
            id="xn--paypal-hk68a decodes to paypal after a BOM",
        ),
        pytest.param(
            "https://xn--paypal-df0c.invalid",
            8,
            "\N{ZERO WIDTH SPACE}",
            id="xn--paypal-df0c decodes to paypal with a ZERO WIDTH SPACE inside",
        ),
        pytest.param(
            "https://xn--abcd-wd7a.invalid",
            8,
            "\N{RIGHT-TO-LEFT OVERRIDE}",
            id="xn--abcd-wd7a decodes to abcd with a RIGHT-TO-LEFT OVERRIDE inside",
        ),
        pytest.param(
            "xn--h6e5bb",
            0,
            "\N{MONGOLIAN FREE VARIATION SELECTOR ONE}",
            id="xn--h6e5bb decodes to Mongolian with a free variation selector",
        ),
    ],
)
def test_decode_punycode_should_detect_labels_that_decode_to_invisible_characters(
    text: str, index: int, char: str
) -> None:
    expected = DecodedText(
        original=text,
        text=text,
        labels=(),
        broken_labels=(ScanHit(index=index, char=char, codepoint=f"U+{ord(char):04X}"),),
    )
    result = decode_punycode(text)
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    ("text", "char"),
    [
        pytest.param(
            "xn--mi7c3a2a.invalid",
            "\N{FULLWIDTH LATIN SMALL LETTER P}",
            id="xn--mi7c3a2a decodes to pay in fullwidth letters",
        ),
        pytest.param(
            "xn--gz1h3a2a.invalid",
            "\N{MATHEMATICAL BOLD SMALL P}",
            id="xn--gz1h3a2a decodes to pay in bold math letters",
        ),
    ],
)
def test_decode_punycode_should_detect_labels_that_decode_to_fullwidth_or_math_letters(
    text: str, char: str
) -> None:
    expected = DecodedText(
        original=text,
        text=text,
        labels=(),
        broken_labels=(ScanHit(index=0, char=char, codepoint=f"U+{ord(char):04X}"),),
    )
    result = decode_punycode(text)
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    ("text", "char"),
    [
        pytest.param(
            "xn--fa-hia.invalid",
            "\N{LATIN SMALL LETTER SHARP S}",
            id="xn--fa-hia decodes to fa with a sharp s, fass to a transitional resolver",
        ),
        pytest.param(
            "xn--3xab.invalid",
            "\N{GREEK SMALL LETTER FINAL SIGMA}",
            id="xn--3xab decodes to Greek with a final sigma",
        ),
        pytest.param(
            "xn--mgbn2ecje63gr19l",
            "\N{ZERO WIDTH NON-JOINER}",
            id="xn--mgbn2ecje63gr19l decodes to Persian with a ZERO WIDTH NON-JOINER",
        ),
        pytest.param(
            "xn--11b2ezcw70k",
            "\N{ZERO WIDTH JOINER}",
            id="xn--11b2ezcw70k decodes to Devanagari with a ZERO WIDTH JOINER",
        ),
    ],
)
def test_decode_punycode_should_detect_labels_that_decode_to_deviation_characters(
    text: str, char: str
) -> None:
    expected = DecodedText(
        original=text,
        text=text,
        labels=(),
        broken_labels=(ScanHit(index=0, char=char, codepoint=f"U+{ord(char):04X}"),),
    )
    result = decode_punycode(text)
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    ("text", "char"),
    [
        pytest.param("xn--abc-tpe3jh", "a", id="xn--abc-tpe3jh: Hebrew, then Latin letters"),
        pytest.param(
            "xn--abc-nzee3a1a3n", "a", id="xn--abc-nzee3a1a3n: Arabic, then Latin letters"
        ),
        pytest.param(
            "xn--5db1ce738x",
            "\N{EM SPACE}",
            id="xn--5db1ce738x: an EM SPACE inside a right-to-left label",
        ),
        pytest.param(
            "xn--abc-wpe3jh",
            "\N{HEBREW LETTER SHIN}",
            id="xn--abc-wpe3jh: Latin letters, then Hebrew",
        ),
        pytest.param("xn--1-2hc5ef", "1", id="xn--1-2hc5ef: a European digit, then Hebrew"),
        pytest.param(
            "xn--9hbcd", "\N{ARABIC-INDIC DIGIT ONE}", id="xn--9hbcd: Arabic-Indic digits only"
        ),
        pytest.param("xn----1hc5ef", "-", id="xn----1hc5ef: Hebrew ending on a hyphen"),
        pytest.param(
            "xn--123-nzee3a1a3n8j",
            "\N{ARABIC-INDIC DIGIT ONE}",
            id="xn--123-nzee3a1a3n8j: European, then Arabic-Indic digits",
        ),
        pytest.param(
            "xn--1-ymcctt3jqi", "1", id="xn--1-ymcctt3jqi: Arabic-Indic, then European digits"
        ),
    ],
)
def test_decode_punycode_should_detect_right_to_left_labels_that_break_the_bidi_rule(
    text: str, char: str
) -> None:
    expected = DecodedText(
        original=text,
        text=text,
        labels=(),
        broken_labels=(ScanHit(index=0, char=char, codepoint=f"U+{ord(char):04X}"),),
    )
    result = decode_punycode(text)
    assert_that(result, equal_to(expected))


def test_decode_punycode_should_detect_malformed_labels_inside_labels() -> None:
    text = "https://xn--xn--zz-.invalid"
    expected = DecodedText(
        original=text,
        text=text,
        labels=(),
        broken_labels=(ScanHit(index=8, char="x", codepoint="U+0078"),),
    )
    result = decode_punycode(text)
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    ("text", "decoded", "labels", "broken_labels"),
    [
        pytest.param(
            "xn--zz.xn--mnchen-3ya.invalid",
            "xn--zz.m\N{LATIN SMALL LETTER U WITH DIAERESIS}nchen.invalid",
            (DecodedLabel(original=range(7, 21), decoded=range(7, 14)),),
            (ScanHit(index=0, char="x", codepoint="U+0078"),),
            id="a broken label before a good one",
        ),
        pytest.param(
            "xn--mnchen-3ya.xn--zz",
            "m\N{LATIN SMALL LETTER U WITH DIAERESIS}nchen.xn--zz",
            (DecodedLabel(original=range(14), decoded=range(7)),),
            (ScanHit(index=15, char="x", codepoint="U+0078"),),
            id="a broken label after a good one",
        ),
        pytest.param(
            "xn--zz xn--99999a",
            "xn--zz xn--99999a",
            (),
            (
                ScanHit(index=0, char="x", codepoint="U+0078"),
                ScanHit(index=7, char="x", codepoint="U+0078"),
            ),
            id="two broken labels",
        ),
    ],
)
def test_decode_punycode_should_detect_every_broken_label_and_decode_the_rest(
    text: str,
    decoded: str,
    labels: tuple[DecodedLabel, ...],
    broken_labels: tuple[ScanHit, ...],
) -> None:
    expected = DecodedText(original=text, text=decoded, labels=labels, broken_labels=broken_labels)
    result = decode_punycode(text)
    assert_that(result, equal_to(expected))
