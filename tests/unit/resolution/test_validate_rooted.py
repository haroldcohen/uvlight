import pytest
from hamcrest import assert_that, equal_to

from patdown import (
    AllowLegitimateCharacters,
    AllowLegitimateColons,
    AllowLegitimateLeadingSlashes,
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
        pytest.param("reports/~q1.pdf", id="tilde inside a path"),
        pytest.param("files/q1.pdf", id="folder named files"),
        pytest.param("c/q1.pdf", id="one-letter folder"),
    ],
)
def test_validate_should_accept_relative_paths(path: str) -> None:
    result = validate(path)
    assert_that(result, equal_to(Right(value=path)))


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("/help shows the commands", id="slash command"),
        pytest.param("/etc/hosts", id="POSIX absolute path"),
        pytest.param("/", id="slash alone"),
    ],
)
def test_validate_should_accept_a_leading_slash_if_allowed(text: str) -> None:
    result = validate(text, allow={AllowLegitimateLeadingSlashes.LEADING_SLASH})
    assert_that(result, equal_to(Right(value=text)))


# Detected attacks: validate returns Left.


@pytest.mark.parametrize(
    "path",
    [
        pytest.param("/etc/passwd", id="POSIX absolute path"),
        pytest.param("\\Windows\\win.ini", id="Windows rooted path"),
        pytest.param("\\\\server\\share\\q1.pdf", id="UNC path"),
        pytest.param("//server/share/q1.pdf", id="UNC path with slashes"),
        pytest.param("\\\\?\\C:\\Windows", id="Windows device path with a question mark"),
        pytest.param("\\\\.\\pipe\\q1", id="Windows device path with a dot"),
        pytest.param("\\\\.\\C:\\Windows", id="Windows device path with a dot before a drive"),
        pytest.param("//?/C:/Windows", id="Windows device path with slashes"),
        pytest.param("C:\\Windows\\win.ini", id="drive letter with a backslash"),
        pytest.param("c:/Windows/win.ini", id="lowercase drive letter with a slash"),
        pytest.param("C:win.ini", id="drive-relative path"),
        pytest.param("~", id="home alone"),
        pytest.param("~/.ssh/id_rsa", id="home folder"),
        pytest.param("~root/.ssh/id_rsa", id="home folder of another user"),
        pytest.param("file:///etc/passwd", id="file URL"),
        pytest.param("FILE:/etc/passwd", id="file URL in capitals"),
    ],
)
def test_validate_should_detect_rooted_paths(path: str) -> None:
    expected = Left(
        value=[
            InjectionError(
                "Rooted path detected",
                hits=[ScanHit(index=0, char=path[0], codepoint=f"U+{ord(path[0]):04X}")],
            )
        ]
    )
    result = validate(path)
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    ("path", "allowed"),
    [
        pytest.param(
            "//server/share",
            AllowLegitimateLeadingSlashes.LEADING_SLASH,
            id="UNC path with a leading slash allowed",
        ),
        pytest.param(
            "/\\server\\share",
            AllowLegitimateLeadingSlashes.LEADING_SLASH,
            id="UNC path with mixed slashes with a leading slash allowed",
        ),
        pytest.param(
            "\\Windows",
            AllowLegitimateLeadingSlashes.LEADING_SLASH,
            id="leading backslash with a leading slash allowed",
        ),
        pytest.param(
            "~/q1.pdf",
            AllowLegitimateLeadingSlashes.LEADING_SLASH,
            id="home folder with a leading slash allowed",
        ),
        pytest.param(
            "C:\\Windows", AllowLegitimateColons.COLON, id="drive letter with colons allowed"
        ),
        pytest.param(
            "file:///etc/passwd", AllowLegitimateColons.COLON, id="file URL with colons allowed"
        ),
    ],
)
def test_validate_should_detect_other_rooted_paths_even_if_allowed(
    path: str, allowed: AllowLegitimateCharacters
) -> None:
    expected = Left(
        value=[
            InjectionError(
                "Rooted path detected",
                hits=[ScanHit(index=0, char=path[0], codepoint=f"U+{ord(path[0]):04X}")],
            )
        ]
    )
    result = validate(path, allow={allowed})
    assert_that(result, equal_to(expected))
