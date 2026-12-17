from enum import auto

import pytest
from hamcrest import assert_that, equal_to

from patdown.core.allow_legitimate_characters import AllowLegitimateCharacters
from patdown.core.either import Either, Left, Right
from patdown.core.injection_error import InjectionError
from patdown.core.scan_hit import ScanHit
from patdown.core.smuggling.invisible_characters import AllowLegitimateInvisibleCharacters
from patdown.core.validate import validate_text

ZWJ = "\N{ZERO WIDTH JOINER}"
ZWNJ = "\N{ZERO WIDTH NON-JOINER}"
VS16 = "\N{VARIATION SELECTOR-16}"
KA_VIRAMA = "\N{DEVANAGARI LETTER KA}\N{DEVANAGARI SIGN VIRAMA}"
KHAH_WAW_ALEF_HEH_MEEM = (
    "\N{ARABIC LETTER KHAH}\N{ARABIC LETTER WAW}\N{ARABIC LETTER ALEF}"
    "\N{ARABIC LETTER HEH}\N{ARABIC LETTER MEEM}"
)  # with MEEM FARSI YEH in front: "I want"


@pytest.mark.parametrize(
    "text",
    [
        f"\N{WOMAN}\N{EMOJI MODIFIER FITZPATRICK TYPE-4}{ZWJ}\N{PERSONAL COMPUTER}",  # technologist
        f"\N{WAVING WHITE FLAG}{VS16}{ZWJ}\N{RAINBOW}",  # rainbow flag
        f"\N{HEAVY BLACK HEART}{VS16}{ZWJ}\N{FIRE}",  # heart on fire
        f"\N{WAVING BLACK FLAG}{ZWJ}\N{SKULL AND CROSSBONES}{VS16}",  # pirate flag
        f"\N{MAN}{ZWJ}\N{EMOJI COMPONENT RED HAIR}",  # man with red hair
        f"\N{WOMAN}{ZWJ}\N{HEAVY BLACK HEART}{VS16}{ZWJ}\N{KISS MARK}{ZWJ}\N{MAN}",  # kiss
        f"{KA_VIRAMA}{ZWJ}\N{DEVANAGARI LETTER SSA}",  # half form
        f"{KA_VIRAMA}{ZWNJ}\N{DEVANAGARI LETTER SSA}",  # visible virama
        f"\N{ARABIC LETTER MEEM}\N{ARABIC LETTER FARSI YEH}{ZWNJ}{KHAH_WAW_ALEF_HEH_MEEM}",
        f"\N{ARABIC LETTER FARSI YEH}\N{ARABIC KASRA}{ZWNJ}\N{ARABIC LETTER KHAH}",  # kasra
        "0\N{VARIATION SELECTOR-1}",  # slashed zero: variation selectors are not this scanner's
        "\N{CJK UNIFIED IDEOGRAPH-845B}\N{VARIATION SELECTOR-256}",  # last ideographic VS
    ],
)
def test_validate_text_should_accept_legitimate_invisible_characters(
    text: str,
) -> None:
    expected = Right(value=text)
    result = validate_text(text=text)
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    ("text", "index"),
    [
        ("ign\N{ZERO WIDTH SPACE}ore", 3),
        (f"ign{ZWJ}ore", 3),
        (f"ign{ZWNJ}ore", 3),
        (f"\N{GRINNING FACE}{ZWJ}a", 1),  # emoji before, Latin after
        (f"a{ZWJ}\N{GRINNING FACE}", 1),  # Latin before, emoji after
        (f"\N{GRINNING FACE}{ZWJ}", 1),  # nothing after
        (f"\N{ARABIC LETTER FARSI YEH}{ZWNJ}a", 1),  # Arabic before, Latin after
        (f"a{ZWNJ}\N{ARABIC LETTER KHAH}", 1),  # Latin before, Arabic after
        (f"\N{ARABIC LETTER FARSI YEH}{ZWJ}\N{ARABIC LETTER KHAH}", 1),  # no ZWJ in Arabic
        (f"\N{ARABIC-INDIC DIGIT ONE}{ZWNJ}\N{ARABIC LETTER KHAH}", 1),  # digit before
        (f"\N{ARABIC LETTER FARSI YEH}{ZWNJ}\N{ARABIC-INDIC DIGIT ONE}", 1),  # digit after
        (f"\N{DEVANAGARI LETTER KA}{ZWJ}\N{DEVANAGARI LETTER SSA}", 1),  # no virama before
        ("\N{ZERO WIDTH NO-BREAK SPACE}hello", 0),  # byte order mark
        ("hel\N{ZERO WIDTH NO-BREAK SPACE}lo", 3),
        ("ign\N{SOFT HYPHEN}ore", 3),
        ("ign\N{COMBINING GRAPHEME JOINER}ore", 3),
        ("ign\N{WORD JOINER}ore", 3),
        ("x\N{INVISIBLE TIMES}y", 1),
        ("\N{HANGUL FILLER}", 0),  # a "blank" user name
        ("\N{HALFWIDTH HANGUL FILLER}", 0),
        ("\N{MONGOLIAN LETTER A}\N{MONGOLIAN FREE VARIATION SELECTOR ONE}", 1),
        ("\N{MONGOLIAN LETTER NA}\N{MONGOLIAN VOWEL SEPARATOR}\N{MONGOLIAN LETTER A}", 1),
        ("\N{KHMER VOWEL INHERENT AQ}", 0),
        ("\N{SHORTHAND FORMAT LETTER OVERLAP}", 0),
        ("\N{MUSICAL SYMBOL BEGIN BEAM}", 0),
        ("a\U0000fff0", 1),  # unassigned, default ignorable
        ("a\U000e0080", 1),  # unassigned, just above the tag characters
        ("\N{CJK UNIFIED IDEOGRAPH-845B}\U000e01f0", 1),  # unassigned, above the VS
    ],
)
def test_validate_text_should_detect_invisible_character_smuggling(
    text: str,
    index: int,
) -> None:
    char = text[index]
    expected = Left(
        value=InjectionError(
            "Invisible character smuggling detected",
            hits=[ScanHit(index=index, char=char, codepoint=f"U+{ord(char):04X}")],
        )
    )
    result = validate_text(text=text)
    assert_that(result, equal_to(expected))


class AllowLegitimateOtherCharacters(AllowLegitimateCharacters):
    SOMETHING = auto()


@pytest.mark.parametrize(
    ("text", "allow", "expected"),
    [
        (
            "\N{ZERO WIDTH NO-BREAK SPACE}hello",
            {AllowLegitimateInvisibleCharacters.LEADING_BOM},
            Right(value="\N{ZERO WIDTH NO-BREAK SPACE}hello"),
        ),
        (
            "hel\N{ZERO WIDTH NO-BREAK SPACE}lo",  # not leading
            {AllowLegitimateInvisibleCharacters.LEADING_BOM},
            Left(
                value=InjectionError(
                    "Invisible character smuggling detected",
                    hits=[
                        ScanHit(index=3, char="\N{ZERO WIDTH NO-BREAK SPACE}", codepoint="U+FEFF")
                    ],
                )
            ),
        ),
        (
            "\N{ZERO WIDTH NO-BREAK SPACE}\N{ZERO WIDTH NO-BREAK SPACE}hello",  # 2nd one
            {AllowLegitimateInvisibleCharacters.LEADING_BOM},
            Left(
                value=InjectionError(
                    "Invisible character smuggling detected",
                    hits=[
                        ScanHit(index=1, char="\N{ZERO WIDTH NO-BREAK SPACE}", codepoint="U+FEFF")
                    ],
                )
            ),
        ),
        (
            "\N{ZERO WIDTH NO-BREAK SPACE}hello",  # another technique's flag changes nothing here
            {AllowLegitimateOtherCharacters.SOMETHING},
            Left(
                value=InjectionError(
                    "Invisible character smuggling detected",
                    hits=[
                        ScanHit(index=0, char="\N{ZERO WIDTH NO-BREAK SPACE}", codepoint="U+FEFF")
                    ],
                )
            ),
        ),
    ],
)
def test_validate_text_should_allow_a_leading_bom_when_asked(
    text: str,
    allow: set[AllowLegitimateCharacters],
    expected: Either[InjectionError, str],
) -> None:
    result = validate_text(text=text, allow=allow)
    assert_that(result, equal_to(expected))


MONGOLIAN_A = "\N{MONGOLIAN LETTER A}"
MONGOLIAN_NA = "\N{MONGOLIAN LETTER NA}"
MONGOLIAN_ONE = "\N{MONGOLIAN DIGIT ONE}"
FVS1 = "\N{MONGOLIAN FREE VARIATION SELECTOR ONE}"
MVS = "\N{MONGOLIAN VOWEL SEPARATOR}"
ALLOW_MONGOLIAN = {AllowLegitimateInvisibleCharacters.MONGOLIAN_VARIATION_SELECTORS}


@pytest.mark.parametrize(
    "text",
    [
        f"{MONGOLIAN_A}{FVS1}",
        f"{MONGOLIAN_A}\N{MONGOLIAN FREE VARIATION SELECTOR TWO}",
        f"{MONGOLIAN_A}\N{MONGOLIAN FREE VARIATION SELECTOR THREE}",
        f"{MONGOLIAN_A}\N{MONGOLIAN FREE VARIATION SELECTOR FOUR}",
        f"{MONGOLIAN_NA}{MVS}{MONGOLIAN_A}",  # vowel separator before a final A
    ],
)
def test_validate_text_should_allow_mongolian_variation_selectors_when_asked(
    text: str,
) -> None:
    result = validate_text(text=text, allow=ALLOW_MONGOLIAN)
    assert_that(result, equal_to(Right(value=text)))


@pytest.mark.parametrize(
    ("text", "index"),
    [
        (f"a{FVS1}", 1),  # after a Latin letter
        (f"{MONGOLIAN_ONE}{FVS1}", 1),  # after a Mongolian digit
        (f"{MONGOLIAN_NA}{MVS}", 1),  # nothing after
        (f"a{MVS}{MONGOLIAN_A}", 1),
        (f"{MONGOLIAN_NA}{MVS}a", 1),
        (f"{MONGOLIAN_ONE}{MVS}{MONGOLIAN_A}", 1),
        (f"{MONGOLIAN_NA}{MVS}{MONGOLIAN_ONE}", 1),
    ],
)
def test_validate_text_should_reject_misplaced_mongolian_variation_selectors(
    text: str,
    index: int,
) -> None:
    char = text[index]
    expected = Left(
        value=InjectionError(
            "Invisible character smuggling detected",
            hits=[ScanHit(index=index, char=char, codepoint=f"U+{ord(char):04X}")],
        )
    )
    result = validate_text(text=text, allow=ALLOW_MONGOLIAN)
    assert_that(result, equal_to(expected))


def test_validate_text_should_combine_flags_of_one_technique() -> None:
    text = f"\N{ZERO WIDTH NO-BREAK SPACE}{MONGOLIAN_A}{FVS1}"
    allow = {
        AllowLegitimateInvisibleCharacters.LEADING_BOM
        | AllowLegitimateInvisibleCharacters.MONGOLIAN_VARIATION_SELECTORS
    }
    result = validate_text(text=text, allow=allow)
    assert_that(result, equal_to(Right(value=text)))


def test_validate_text_should_keep_mongolian_rejected_under_the_bom_flag() -> None:
    text = f"{MONGOLIAN_A}{FVS1}"
    expected = Left(
        value=InjectionError(
            "Invisible character smuggling detected",
            hits=[ScanHit(index=1, char=FVS1, codepoint="U+180B")],
        )
    )
    result = validate_text(text=text, allow={AllowLegitimateInvisibleCharacters.LEADING_BOM})
    assert_that(result, equal_to(expected))


def test_validate_text_should_leave_two_mongolian_selectors_in_a_row_to_their_scanner() -> None:
    text = f"{MONGOLIAN_A}{FVS1}\N{MONGOLIAN FREE VARIATION SELECTOR TWO}"
    expected = Left(
        value=InjectionError(
            "Variation selector smuggling detected",
            hits=[ScanHit(index=1, char=FVS1, codepoint="U+180B")],
        )
    )
    result = validate_text(text=text, allow=ALLOW_MONGOLIAN)
    assert_that(result, equal_to(expected))
