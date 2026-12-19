import pytest
from hamcrest import assert_that, equal_to

from patdown import InjectionError, Left, Right, ScanHit, validate_path

# Accepted paths: validate_path returns Right.


@pytest.mark.parametrize(
    "path",
    [
        pytest.param("./q1.pdf", id="current folder"),
        pytest.param("notes..txt", id="two dots inside a name"),
        pytest.param("..hidden/q1.pdf", id="name starting with two dots"),
        pytest.param("reports../q1.pdf", id="name ending with two dots"),
        pytest.param("...", id="three dots"),
    ],
)
def test_validate_path_should_accept_names_with_dots(path: str) -> None:
    result = validate_path(path)
    assert_that(result, equal_to(Right(value=path)))


# Detected attacks: validate_path returns Left.


@pytest.mark.parametrize(
    ("path", "indexes"),
    [
        pytest.param("../etc/passwd", [0], id="parent segment first"),
        pytest.param("reports/../../etc/passwd", [8, 11], id="two parent segments"),
        pytest.param("reports\\..\\secret", [8], id="parent segment between backslashes"),
        pytest.param("reports/..", [8], id="parent segment last"),
        pytest.param("..", [0], id="parent segment alone"),
        pytest.param("..;/admin", [0], id="Tomcat parent segment with a path parameter"),
    ],
)
def test_validate_path_should_detect_path_traversal(path: str, indexes: list[int]) -> None:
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
