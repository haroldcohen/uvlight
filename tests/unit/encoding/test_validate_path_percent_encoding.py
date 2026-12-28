import pytest
from hamcrest import assert_that, equal_to

from patdown import InjectionError, Left, Right, ScanHit, validate_path

# Accepted paths: validate_path returns Right.


@pytest.mark.parametrize(
    "path",
    [
        pytest.param("q1%20draft.pdf", id="encoded space"),
        pytest.param("caf%C3%A9/q1.pdf", id="encoded e with acute accent"),
    ],
)
def test_validate_path_should_accept_clean_percent_encoding(path: str) -> None:
    result = validate_path(path)
    assert_that(result, equal_to(Right(value=path)))


# Detected attacks: validate_path returns Left.


@pytest.mark.parametrize(
    ("path", "indexes"),
    [
        pytest.param("%2e%2e%2fetc/passwd", [0], id="encoded parent segment"),
        pytest.param("reports/%2e%2e/etc", [8], id="encoded dots between slashes"),
        pytest.param("reports/..%2fetc", [8], id="literal dots before an encoded slash"),
        pytest.param("reports/..%5cetc", [8], id="literal dots before an encoded backslash"),
        pytest.param("%252e%252e%252fetc", [0], id="double encoded parent segment"),
        pytest.param("%2e%2e%2f%2e%2e%2fetc", [0], id="two parent segments in one run"),
        pytest.param("%2e%2e/%2e%2e/etc", [0, 7], id="two parent segments in two runs"),
    ],
)
def test_validate_path_should_detect_percent_encoded_path_traversal(
    path: str, indexes: list[int]
) -> None:
    expected = Left(
        value=[
            InjectionError(
                "Path traversal detected",
                hits=[
                    ScanHit(index=index, char=path[index], codepoint=f"U+{ord(path[index]):04X}")
                    for index in indexes
                ],
            )
        ]
    )
    result = validate_path(path)
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    ("path", "index", "attack"),
    [
        pytest.param("%2fetc/passwd", 0, "Rooted path detected", id="encoded leading slash"),
        pytest.param(
            "%2e%2e%2e/q1.pdf", 0, "Trailing dots or spaces detected", id="three encoded dots"
        ),
        pytest.param(
            "q1%00.pdf", 2, "Control character smuggling detected", id="encoded null byte"
        ),
        pytest.param(
            "q1%E2%80%AE.pdf", 2, "Bidi spoofing detected", id="encoded RIGHT-TO-LEFT OVERRIDE"
        ),
        pytest.param(
            "%EF%BC%8E%EF%BC%8E/etc",
            0,
            "Dot and slash homoglyphs detected",
            id="encoded FULLWIDTH FULL STOPs",
        ),
    ],
)
def test_validate_path_should_detect_attacks_hidden_in_percent_encoding(
    path: str, index: int, attack: str
) -> None:
    expected = Left(
        value=[
            InjectionError(
                attack,
                hits=[
                    ScanHit(index=index, char=path[index], codepoint=f"U+{ord(path[index]):04X}")
                ],
            )
        ]
    )
    result = validate_path(path)
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    ("path", "index"),
    [
        pytest.param("%c0%ae%c0%ae/etc", 0, id="overlong dots"),
        pytest.param("%25c0%25ae%25c0%25ae/etc", 0, id="double encoded overlong dots"),
    ],
)
def test_validate_path_should_detect_malformed_percent_encoding(path: str, index: int) -> None:
    expected = Left(
        value=[
            InjectionError(
                "Malformed percent-encoding detected",
                hits=[
                    ScanHit(index=index, char=path[index], codepoint=f"U+{ord(path[index]):04X}")
                ],
            )
        ]
    )
    result = validate_path(path)
    assert_that(result, equal_to(expected))
