import pytest
from hamcrest import assert_that, equal_to

from patdown import InjectionError, Left, Right, ScanHit, validate_path

# Accepted paths: validate_path returns Right.


@pytest.mark.parametrize(
    "path",
    [
        pytest.param("reports/~q1.pdf", id="tilde inside a path"),
        pytest.param("files/q1.pdf", id="folder named files"),
        pytest.param("c/q1.pdf", id="one-letter folder"),
    ],
)
def test_validate_path_should_accept_relative_paths(path: str) -> None:
    result = validate_path(path)
    assert_that(result, equal_to(Right(value=path)))


# Detected attacks: validate_path returns Left.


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
def test_validate_path_should_detect_rooted_paths(path: str) -> None:
    expected = Left(
        value=[
            InjectionError(
                "Rooted path detected",
                hits=[ScanHit(index=0, char=path[0], codepoint=f"U+{ord(path[0]):04X}")],
            )
        ]
    )
    result = validate_path(path)
    assert_that(result, equal_to(expected))
