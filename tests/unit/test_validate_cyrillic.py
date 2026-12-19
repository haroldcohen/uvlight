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
            "\N{CYRILLIC SMALL LETTER BYELORUSSIAN-UKRAINIAN I}",
            id="lone Cyrillic i: whole-script confusable, accepted for now",
        ),
        pytest.param(
            "\N{CYRILLIC SMALL LETTER ZHE}\N{CYRILLIC SMALL LETTER I}\N{CYRILLIC SMALL LETTER ZE}"
            "\N{CYRILLIC SMALL LETTER EN}\N{CYRILLIC SMALL LETTER SOFT SIGN}",
            id='all-Cyrillic word "life", no Latin lookalikes',
        ),
        pytest.param(
            "\N{CYRILLIC SMALL LETTER ZHE}\N{CYRILLIC SMALL LETTER I}\N{CYRILLIC SMALL LETTER ZE}"
            "\N{CYRILLIC SMALL LETTER EN}\N{CYRILLIC SMALL LETTER SOFT SIGN} world",
            id="Cyrillic word next to a Latin word",
        ),
    ],
)
def test_validate_text_should_accept_clean_cyrillic_text(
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
            "p\N{CYRILLIC SMALL LETTER A}ypal",
            InjectionError(
                "Cyrillic homoglyphs detected",
                hits=[
                    ScanHit(
                        index=1,
                        char="\N{CYRILLIC SMALL LETTER A}",
                        codepoint=f"U+{ord('\N{CYRILLIC SMALL LETTER A}'):04X}",
                    )
                ],
            ),
            id="Cyrillic a inside paypal",
        ),
        pytest.param(
            "p\N{CYRILLIC SMALL LETTER A}ypal.invalid",
            InjectionError(
                "Cyrillic homoglyphs detected",
                hits=[
                    ScanHit(
                        index=1,
                        char="\N{CYRILLIC SMALL LETTER A}",
                        codepoint=f"U+{ord('\N{CYRILLIC SMALL LETTER A}'):04X}",
                    )
                ],
            ),
            id="Cyrillic a inside a domain name",
        ),
        pytest.param(
            "pa\N{CYRILLIC LETTER SMALL CAPITAL EL}",
            InjectionError(
                "Cyrillic homoglyphs detected",
                hits=[
                    ScanHit(
                        index=2,
                        char="\N{CYRILLIC LETTER SMALL CAPITAL EL}",
                        codepoint=f"U+{ord('\N{CYRILLIC LETTER SMALL CAPITAL EL}'):04X}",
                    )
                ],
            ),
            id="Cyrillic small capital el after Latin letters",
        ),
    ],
)
def test_validate_text_should_detect_cyrillic_homoglyph(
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
            "\N{CYRILLIC SMALL LETTER ER}\N{CYRILLIC SMALL LETTER A}ypal",
            [0, 1],
            id="Cyrillic er and a inside paypal",
        ),
        pytest.param(
            "p\N{CYRILLIC SMALL LETTER A}ypal \N{CYRILLIC SMALL LETTER A}pple",
            [1, 7],
            id="a Cyrillic a in two words",
        ),
    ],
)
def test_validate_text_should_detect_every_cyrillic_homoglyph(
    text: str,
    indexes: list[int],
) -> None:
    expected = Left(
        value=[
            InjectionError(
                "Cyrillic homoglyphs detected",
                hits=[
                    ScanHit(index=index, char=text[index], codepoint=f"U+{ord(text[index]):04X}")
                    for index in indexes
                ],
            )
        ]
    )
    result = validate_text(text=text)
    assert_that(result, equal_to(expected))
