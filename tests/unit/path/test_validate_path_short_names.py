import pytest
from hamcrest import assert_that, equal_to

from patdown import InjectionError, Left, Right, ScanHit, validate_path

# Accepted paths: validate_path returns Right.


@pytest.mark.parametrize(
    "path",
    [
        pytest.param("reports/draft~1-final.txt", id="name too long before the dot"),
        pytest.param("reports/abcdefg~1.pdf", id="seven characters before the tilde"),
        pytest.param("reports/ABCDEF~12.pdf", id="nine characters before the dot"),
        pytest.param("reports/ab~.pdf", id="no digit before the dot"),
        pytest.param("reports/ab~1.c.h", id="two short extensions"),
        pytest.param("reports/ab~1.html", id="extension of four characters"),
        pytest.param("reports/q1~1.tar.gz", id="two extensions"),
        pytest.param("reports/q1~draft.pdf", id="no digit after the tilde"),
        pytest.param("reports/a~b~1.pdf", id="two tildes"),
    ],
)
def test_validate_path_should_accept_names_that_are_not_short_names(path: str) -> None:
    result = validate_path(path)
    assert_that(result, equal_to(Right(value=path)))


# Detected attacks: validate_path returns Left.


@pytest.mark.parametrize(
    ("path", "indexes"),
    [
        pytest.param("PROGRA~1/q1.pdf", [0], id="folder short name"),
        pytest.param("reports/WEB~1.CON", [8], id="file short name"),
        pytest.param("reports/web~1.con", [8], id="file short name in small letters"),
        pytest.param("reports\\ABCDEF~1.TXT", [8], id="six characters before the tilde"),
        pytest.param("reports/AB~123", [8], id="three digits"),
        pytest.param("reports/AB~10", [8], id="digit zero"),
        pytest.param("reports/v~2.pdf", [8], id="one character before the tilde"),
        pytest.param("reports/ab~1.c", [8], id="extension of one character"),
        pytest.param("PROGRA~1\\WEB~1.CON", [0, 9], id="two short names"),
    ],
)
def test_validate_path_should_detect_short_names(path: str, indexes: list[int]) -> None:
    expected = Left(
        value=[
            InjectionError(
                "8.3 short name detected",
                hits=[
                    ScanHit(index=index, char=path[index], codepoint=f"U+{ord(path[index]):04X}")
                    for index in indexes
                ],
            )
        ]
    )
    result = validate_path(path)
    assert_that(result, equal_to(expected))
