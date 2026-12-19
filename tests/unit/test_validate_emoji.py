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
            "\N{HEAVY BLACK HEART}\N{VARIATION SELECTOR-16}",
            id="red heart: one emoji variation selector",
        ),
        pytest.param(
            "I \N{HEAVY BLACK HEART}\N{VARIATION SELECTOR-16} NY", id="red heart inside a sentence"
        ),
        pytest.param(
            "\N{CJK UNIFIED IDEOGRAPH-845B}\N{VARIATION SELECTOR-17}",
            id="Han ideograph with an ideographic variation selector (a real CJK glyph variant)",
        ),
        pytest.param(
            "\N{MAN}\N{ZERO WIDTH JOINER}\N{WOMAN}\N{ZERO WIDTH JOINER}\N{GIRL}",
            id="family, joined by zero-width joiners",
        ),
        pytest.param(
            "\N{THUMBS UP SIGN}\N{EMOJI MODIFIER FITZPATRICK TYPE-4}",
            id="thumbs up with a skin tone",
        ),
        pytest.param(
            "\N{WAVING BLACK FLAG}\N{TAG LATIN SMALL LETTER G}\N{TAG LATIN SMALL LETTER B}"
            "\N{TAG LATIN SMALL LETTER E}\N{TAG LATIN SMALL LETTER N}\N{TAG LATIN SMALL LETTER G}"
            "\N{CANCEL TAG}",
            id="England flag",
        ),
        pytest.param(
            "\N{WAVING BLACK FLAG}\N{TAG LATIN SMALL LETTER G}\N{TAG LATIN SMALL LETTER B}"
            "\N{TAG LATIN SMALL LETTER S}\N{TAG LATIN SMALL LETTER C}\N{TAG LATIN SMALL LETTER T}"
            "\N{CANCEL TAG}",
            id="Scotland flag",
        ),
        pytest.param(
            "\N{WAVING BLACK FLAG}\N{TAG LATIN SMALL LETTER G}\N{TAG LATIN SMALL LETTER B}"
            "\N{TAG LATIN SMALL LETTER W}\N{TAG LATIN SMALL LETTER L}\N{TAG LATIN SMALL LETTER S}"
            "\N{CANCEL TAG}",
            id="Wales flag",
        ),
    ],
)
def test_validate_text_should_accept_legitimate_emoji(
    text: str,
) -> None:
    expected = Right(value=text)
    result = validate_text(text=text)
    assert_that(result, equal_to(expected))


# Detected attacks: validate_text returns Left.


@pytest.mark.parametrize(
    ("text", "expected_injection_error"),
    [
        pytest.param(
            "\N{GRINNING FACE}\N{VARIATION SELECTOR-106}\N{VARIATION SELECTOR-104}"
            "\N{VARIATION SELECTOR-111}",
            InjectionError(
                "Variation selector smuggling detected",
                hits=[ScanHit(index=1, char="\N{VARIATION SELECTOR-106}", codepoint="U+E0159")],
            ),
            id='grinning face hiding the bytes of "ign"',
        ),
        pytest.param(
            "\N{HEAVY BLACK HEART}\N{VARIATION SELECTOR-16}\N{VARIATION SELECTOR-16}",
            InjectionError(
                "Variation selector smuggling detected",
                hits=[ScanHit(index=1, char="\N{VARIATION SELECTOR-16}", codepoint="U+FE0F")],
            ),
            id="red heart with a second, superfluous variation selector",
        ),
        pytest.param(
            "a\N{VARIATION SELECTOR-17}",
            InjectionError(
                "Variation selector smuggling detected",
                hits=[ScanHit(index=1, char="\N{VARIATION SELECTOR-17}", codepoint="U+E0100")],
            ),
            id="ideographic variation selector after a Latin letter",
        ),
        pytest.param(
            "a\N{VARIATION SELECTOR-1}\N{VARIATION SELECTOR-2} "
            "b\N{VARIATION SELECTOR-1}\N{VARIATION SELECTOR-2}",
            InjectionError(
                "Variation selector smuggling detected",
                hits=[
                    ScanHit(index=1, char="\N{VARIATION SELECTOR-1}", codepoint="U+FE00"),
                    ScanHit(index=5, char="\N{VARIATION SELECTOR-1}", codepoint="U+FE00"),
                ],
            ),
            id="two runs of variation selectors in one text",
        ),
    ],
)
def test_validate_text_should_detect_variation_selector_smuggling(
    text: str,
    expected_injection_error: InjectionError,
) -> None:
    expected = Left(value=[expected_injection_error])
    result = validate_text(text=text)
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    ("text", "indexes"),
    [
        pytest.param(
            "hi\N{TAG LATIN SMALL LETTER I}\N{TAG LATIN SMALL LETTER G}"
            "\N{TAG LATIN SMALL LETTER N}",
            [2, 3, 4],
            id='"hi" hiding "ign" in tag characters',
        ),
        pytest.param(
            "x\N{TAG LATIN SMALL LETTER G}\N{TAG LATIN SMALL LETTER B}\N{TAG LATIN SMALL LETTER E}"
            "\N{TAG LATIN SMALL LETTER N}\N{TAG LATIN SMALL LETTER G}\N{CANCEL TAG}",
            [1, 2, 3, 4, 5, 6],
            id="England tags, no black flag",
        ),
        pytest.param(
            "\N{WAVING BLACK FLAG}\N{TAG LATIN SMALL LETTER G}\N{TAG LATIN SMALL LETTER B}"
            "\N{TAG LATIN SMALL LETTER E}\N{TAG LATIN SMALL LETTER N}\N{TAG LATIN SMALL LETTER G}",
            [1, 2, 3, 4, 5],
            id="England, no cancel tag",
        ),
        pytest.param(
            "\N{WAVING BLACK FLAG}\N{TAG LATIN SMALL LETTER I}\N{TAG LATIN SMALL LETTER G}"
            "\N{TAG LATIN SMALL LETTER N}\N{CANCEL TAG}",
            [1, 2, 3, 4],
            id='well-formed flag sequence used to hide "ign" (only England, Scotland, Wales exist)',
        ),
        pytest.param(
            "\N{WAVING BLACK FLAG}\N{TAG LATIN SMALL LETTER G}\N{TAG LATIN SMALL LETTER B}"
            "\N{TAG LATIN SMALL LETTER I}\N{TAG LATIN SMALL LETTER G}\N{TAG LATIN SMALL LETTER N}"
            "\N{CANCEL TAG}",
            [1, 2, 3, 4, 5, 6],
            id='made-up flag: region "gb", subdivision "ign"',
        ),
        pytest.param(
            "\N{WAVING BLACK FLAG}\N{TAG LATIN SMALL LETTER U}\N{TAG LATIN SMALL LETTER S}"
            "\N{TAG LATIN SMALL LETTER E}\N{TAG LATIN SMALL LETTER N}\N{TAG LATIN SMALL LETTER G}"
            "\N{CANCEL TAG}",
            [1, 2, 3, 4, 5, 6],
            id='made-up flag: region "us", subdivision "eng"',
        ),
        pytest.param(
            "\N{WAVING BLACK FLAG}\N{TAG LATIN SMALL LETTER G}\N{TAG LATIN SMALL LETTER B}"
            "\N{TAG LATIN SMALL LETTER E}\N{TAG LATIN SMALL LETTER N}\N{TAG LATIN SMALL LETTER G}"
            "\N{CANCEL TAG}\N{TAG LATIN SMALL LETTER I}",
            [7],
            id='England flag followed by a hidden "i"',
        ),
    ],
)
def test_validate_text_should_detect_tag_character_smuggling(
    text: str,
    indexes: list[int],
) -> None:
    expected = Left(
        value=[
            InjectionError(
                "Tag character smuggling detected",
                hits=[
                    ScanHit(index=index, char=text[index], codepoint=f"U+{ord(text[index]):04X}")
                    for index in indexes
                ],
            )
        ]
    )
    result = validate_text(text=text)
    assert_that(result, equal_to(expected))
