import pytest
from hamcrest import assert_that, equal_to

from uvlight import (
    AllowLegitimateTrailingDotsAndSpaces,
    InjectionError,
    Left,
    Right,
    ScanHit,
    validate,
)

# Accepted text: validate returns Right.


@pytest.mark.parametrize(
    "path",
    [
        pytest.param("./q1.pdf", id="current folder first"),
        pytest.param("reports/./q1.pdf", id="current folder inside"),
        pytest.param("reports/.", id="current folder last"),
        pytest.param(".hidden/q1.pdf", id="name starting with a dot"),
        pytest.param("reports/ q1.pdf", id="name starting with a space"),
        pytest.param("reports/q1 draft.pdf", id="space inside a name"),
    ],
)
def test_validate_should_accept_dots_and_spaces_windows_keeps(path: str) -> None:
    result = validate(path)
    assert_that(result, equal_to(Right(value=path)))


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("See you tomorrow.", id="full stop ending a sentence"),
        pytest.param("Wait...", id="three dots ending a sentence"),
        pytest.param("Hello ", id="space ending a text"),
    ],
)
def test_validate_should_accept_trailing_dots_and_spaces_if_allowed(text: str) -> None:
    allow = {AllowLegitimateTrailingDotsAndSpaces.TRAILING_DOTS_AND_SPACES}
    result = validate(text, allow=allow)
    assert_that(result, equal_to(Right(value=text)))


# Detected attacks: validate returns Left.


@pytest.mark.parametrize(
    ("path", "indexes"),
    [
        pytest.param("shell.php.", [9], id="trailing dot"),
        pytest.param("shell.php ", [9], id="trailing space"),
        pytest.param("shell.php. . ", [9], id="trailing dots and spaces"),
        pytest.param("reports./q1.pdf", [7], id="folder ending with a dot"),
        pytest.param("reports \\q1.pdf", [7], id="folder ending with a space before a backslash"),
        pytest.param("reports../q1.pdf", [7], id="folder ending with two dots"),
        pytest.param("...", [0], id="three dots"),
        pytest.param("reports/. /q1.pdf", [8], id="dot and space"),
        pytest.param(" ", [0], id="space alone"),
        pytest.param("q1./q2.", [2, 6], id="two segments"),
    ],
)
def test_validate_should_detect_trailing_dots_or_spaces(path: str, indexes: list[int]) -> None:
    expected = Left(
        value=[
            InjectionError(
                "Trailing dots or spaces detected",
                hits=[
                    ScanHit(index=index, char=path[index], codepoint=f"U+{ord(path[index]):04X}")
                    for index in indexes
                ],
            )
        ]
    )
    result = validate(path)
    assert_that(result, equal_to(expected))


def test_validate_should_detect_path_traversal_even_if_trailing_dots_are_allowed() -> None:
    expected = Left(
        value=[
            InjectionError(
                "Path traversal detected", hits=[ScanHit(index=8, char=".", codepoint="U+002E")]
            )
        ]
    )
    allow = {AllowLegitimateTrailingDotsAndSpaces.TRAILING_DOTS_AND_SPACES}
    result = validate("reports/..", allow=allow)
    assert_that(result, equal_to(expected))
