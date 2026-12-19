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
        pytest.param("\u0456", id="lone Cyrillic i: whole-script confusable, accepted for now"),
        pytest.param(
            "\u0436\u0438\u0437\u043d\u044c", id='all-Cyrillic word "life", no Latin lookalikes'
        ),
        pytest.param(
            "\u0436\u0438\u0437\u043d\u044c world", id="Cyrillic word next to a Latin word"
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
            "p\u0430ypal",
            InjectionError(
                "Cyrillic homoglyphs detected",
                hits=[ScanHit(index=1, char="\u0430", codepoint=f"U+{ord('\u0430'):04X}")],
            ),
            id="Cyrillic a inside paypal",
        ),
        pytest.param(
            "p\u0430ypal.com",
            InjectionError(
                "Cyrillic homoglyphs detected",
                hits=[ScanHit(index=1, char="\u0430", codepoint=f"U+{ord('\u0430'):04X}")],
            ),
            id="Cyrillic a inside a domain name",
        ),
        pytest.param(
            "pa\u1d2b",
            InjectionError(
                "Cyrillic homoglyphs detected",
                hits=[ScanHit(index=2, char="\u1d2b", codepoint=f"U+{ord('\u1d2b'):04X}")],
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
