import pytest
from hamcrest import assert_that, equal_to

from patdown import (
    AllowLegitimateInvisibleCharacters,
    InjectionError,
    Left,
    Right,
    ScanHit,
    validate_text,
)

BOM = "\N{ZERO WIDTH NO-BREAK SPACE}"
ZWJ = "\N{ZERO WIDTH JOINER}"
ZWNJ = "\N{ZERO WIDTH NON-JOINER}"
VS16 = "\N{VARIATION SELECTOR-16}"
KA_VIRAMA = "\N{DEVANAGARI LETTER KA}\N{DEVANAGARI SIGN VIRAMA}"
KHAH_WAW_ALEF_HEH_MEEM = (
    "\N{ARABIC LETTER KHAH}\N{ARABIC LETTER WAW}\N{ARABIC LETTER ALEF}"
    "\N{ARABIC LETTER HEH}\N{ARABIC LETTER MEEM}"
)  # with MEEM FARSI YEH in front: "I want"


# Accepted text: validate_text returns Right.


@pytest.mark.parametrize(
    "text",
    [
        pytest.param(
            f"\N{WOMAN}\N{EMOJI MODIFIER FITZPATRICK TYPE-4}{ZWJ}\N{PERSONAL COMPUTER}",
            id="woman technologist: skin tone before the ZWJ",
        ),
        pytest.param(
            f"\N{WAVING WHITE FLAG}{VS16}{ZWJ}\N{RAINBOW}", id="rainbow flag: VS16 before the ZWJ"
        ),
        pytest.param(f"\N{HEAVY BLACK HEART}{VS16}{ZWJ}\N{FIRE}", id="heart on fire"),
        pytest.param(f"\N{WAVING BLACK FLAG}{ZWJ}\N{SKULL AND CROSSBONES}{VS16}", id="pirate flag"),
        pytest.param(f"\N{MAN}{ZWJ}\N{EMOJI COMPONENT RED HAIR}", id="man with red hair"),
        pytest.param(
            f"\N{WOMAN}{ZWJ}\N{HEAVY BLACK HEART}{VS16}{ZWJ}\N{KISS MARK}{ZWJ}\N{MAN}",
            id="kiss: three ZWJs",
        ),
        pytest.param(
            f"{KA_VIRAMA}{ZWJ}\N{DEVANAGARI LETTER SSA}",
            id="Devanagari half form: ZWJ after a virama",
        ),
        pytest.param(
            f"{KA_VIRAMA}{ZWNJ}\N{DEVANAGARI LETTER SSA}",
            id="Devanagari visible virama: ZWNJ after a virama",
        ),
        pytest.param(
            f"\N{ARABIC LETTER MEEM}\N{ARABIC LETTER FARSI YEH}{ZWNJ}{KHAH_WAW_ALEF_HEH_MEEM}",
            id='Persian "I want": ZWNJ between Arabic letters',
        ),
        pytest.param(
            f"\N{ARABIC LETTER FARSI YEH}\N{ARABIC KASRA}{ZWNJ}\N{ARABIC LETTER KHAH}",
            id="Persian: kasra before the ZWNJ",
        ),
        pytest.param(
            "\N{BRAILLE PATTERN DOTS-1}\N{BRAILLE PATTERN DOTS-12}", id="Braille letters a and b"
        ),
        pytest.param(
            "0\N{VARIATION SELECTOR-1}",
            id="slashed zero: variation selectors are not this scanner's",
        ),
        pytest.param(
            "\N{CJK UNIFIED IDEOGRAPH-845B}\N{VARIATION SELECTOR-256}",
            id="last ideographic variation selector",
        ),
        pytest.param(
            "\N{ARABIC NUMBER SIGN}\N{ARABIC-INDIC DIGIT ONE}\N{ARABIC-INDIC DIGIT TWO}",
            id="Arabic number sign: a visible format character",
        ),
        pytest.param(
            "\N{ARABIC END OF AYAH}\N{ARABIC-INDIC DIGIT FIVE}",
            id="Arabic end of ayah: a visible format character",
        ),
        pytest.param(
            "\N{SYRIAC ABBREVIATION MARK}\N{SYRIAC LETTER ALAPH}\N{SYRIAC LETTER BETH}",
            id="Syriac abbreviation mark: a visible format character",
        ),
        pytest.param(
            "\N{KAITHI NUMBER SIGN}\N{DEVANAGARI DIGIT ONE}",
            id="Kaithi number sign: a visible format character",
        ),
    ],
)
def test_validate_text_should_accept_legitimate_invisible_characters(
    text: str,
) -> None:
    expected = Right(value=text)
    result = validate_text(text=text)
    assert_that(result, equal_to(expected))


def test_validate_text_should_accept_a_leading_bom_if_allowed() -> None:
    text = f"{BOM}hello"
    result = validate_text(text=text, allow={AllowLegitimateInvisibleCharacters.LEADING_BOM})
    assert_that(result, equal_to(Right(value=text)))


# Detected attacks: validate_text returns Left.


@pytest.mark.parametrize(
    ("text", "index"),
    [
        pytest.param("ign\N{ZERO WIDTH SPACE}ore", 3, id="zero width space splitting a keyword"),
        pytest.param(f"ign{ZWJ}ore", 3, id="ZWJ splitting a keyword"),
        pytest.param(f"ign{ZWNJ}ore", 3, id="ZWNJ splitting a keyword"),
        pytest.param(f"\N{GRINNING FACE}{ZWJ}a", 1, id="ZWJ: emoji before, Latin after"),
        pytest.param(f"a{ZWJ}\N{GRINNING FACE}", 1, id="ZWJ: Latin before, emoji after"),
        pytest.param(f"\N{GRINNING FACE}{ZWJ}", 1, id="ZWJ: emoji before, nothing after"),
        pytest.param(
            f"\N{ARABIC LETTER FARSI YEH}{ZWNJ}a", 1, id="ZWNJ: Arabic letter before, Latin after"
        ),
        pytest.param(
            f"a{ZWNJ}\N{ARABIC LETTER KHAH}", 1, id="ZWNJ: Latin before, Arabic letter after"
        ),
        pytest.param(
            f"\N{ARABIC LETTER FARSI YEH}{ZWJ}\N{ARABIC LETTER KHAH}",
            1,
            id="ZWJ between Arabic letters",
        ),
        pytest.param(
            f"\N{ARABIC-INDIC DIGIT ONE}{ZWNJ}\N{ARABIC LETTER KHAH}",
            1,
            id="ZWNJ: Arabic digit before",
        ),
        pytest.param(
            f"\N{ARABIC LETTER FARSI YEH}{ZWNJ}\N{ARABIC-INDIC DIGIT ONE}",
            1,
            id="ZWNJ: Arabic digit after",
        ),
        pytest.param(
            f"\N{DEVANAGARI LETTER KA}{ZWJ}\N{DEVANAGARI LETTER SSA}",
            1,
            id="ZWJ without a virama before",
        ),
        pytest.param("\N{ZERO WIDTH NO-BREAK SPACE}hello", 0, id="leading byte order mark"),
        pytest.param("hel\N{ZERO WIDTH NO-BREAK SPACE}lo", 3, id="byte order mark inside a word"),
        pytest.param("ign\N{SOFT HYPHEN}ore", 3, id="soft hyphen splitting a keyword"),
        pytest.param(
            "ign\N{COMBINING GRAPHEME JOINER}ore",
            3,
            id="combining grapheme joiner splitting a keyword",
        ),
        pytest.param("ign\N{WORD JOINER}ore", 3, id="word joiner splitting a keyword"),
        pytest.param("x\N{INVISIBLE TIMES}y", 1, id="invisible times between two letters"),
        pytest.param("\N{HANGUL FILLER}", 0, id='Hangul filler as a "blank" user name'),
        pytest.param("\N{HALFWIDTH HANGUL FILLER}", 0, id="halfwidth Hangul filler"),
        pytest.param("admin\N{HANGUL CHOSEONG FILLER}istrator", 5, id="Hangul choseong filler"),
        pytest.param("admin\N{HANGUL JUNGSEONG FILLER}istrator", 5, id="Hangul jungseong filler"),
        pytest.param("admin\N{BRAILLE PATTERN BLANK}istrator", 5, id="Braille blank"),
        pytest.param("\N{KHMER VOWEL INHERENT AQ}", 0, id="Khmer inherent vowel"),
        pytest.param("\N{SHORTHAND FORMAT LETTER OVERLAP}", 0, id="shorthand format control"),
        pytest.param("\N{MUSICAL SYMBOL BEGIN BEAM}", 0, id="musical format control"),
        pytest.param(
            "ign\N{INTERLINEAR ANNOTATION ANCHOR}ore", 3, id="interlinear annotation anchor"
        ),
        pytest.param(
            "ign\N{INTERLINEAR ANNOTATION SEPARATOR}ore", 3, id="interlinear annotation separator"
        ),
        pytest.param(
            "ign\N{INTERLINEAR ANNOTATION TERMINATOR}ore", 3, id="interlinear annotation terminator"
        ),
        pytest.param(
            "ign\N{EGYPTIAN HIEROGLYPH VERTICAL JOINER}ore",
            3,
            id="first Egyptian hieroglyph format control",
        ),
        pytest.param(
            "ign\N{EGYPTIAN HIEROGLYPH END WALLED ENCLOSURE}ore",
            3,
            id="last Egyptian hieroglyph format control",
        ),
        pytest.param("a\U0000fff0", 1, id="unassigned U+FFF0, default ignorable"),
        pytest.param("a\U000e0080", 1, id="unassigned U+E0080, just above the tag characters"),
        pytest.param(
            "\N{CJK UNIFIED IDEOGRAPH-845B}\U000e01f0",
            1,
            id="unassigned U+E01F0, just above the ideographic variation selectors",
        ),
    ],
)
def test_validate_text_should_detect_invisible_character_smuggling(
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


def test_validate_text_should_detect_every_invisible_character() -> None:
    expected = Left(
        value=[
            InjectionError(
                "Invisible character smuggling detected",
                hits=[
                    ScanHit(index=2, char="\N{ZERO WIDTH SPACE}", codepoint="U+200B"),
                    ScanHit(index=4, char="\N{ZERO WIDTH SPACE}", codepoint="U+200B"),
                ],
            )
        ]
    )
    result = validate_text(text="ig\N{ZERO WIDTH SPACE}n\N{ZERO WIDTH SPACE}ore")
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    ("text", "index"),
    [
        pytest.param(f"hel{BOM}lo", 3, id="byte order mark inside a word"),
        pytest.param(f"{BOM}{BOM}hello", 1, id="second byte order mark: only the first one leads"),
    ],
)
def test_validate_text_should_detect_a_bom_after_position_0_even_if_allowed(
    text: str,
    index: int,
) -> None:
    expected = Left(
        value=[
            InjectionError(
                "Invisible character smuggling detected",
                hits=[ScanHit(index=index, char=BOM, codepoint="U+FEFF")],
            )
        ]
    )
    result = validate_text(text=text, allow={AllowLegitimateInvisibleCharacters.LEADING_BOM})
    assert_that(result, equal_to(expected))
