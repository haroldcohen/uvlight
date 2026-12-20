import pytest
from hamcrest import assert_that, equal_to

from patdown import InjectionError, Left, ScanHit, validate_path

# Detected attacks: validate_path returns Left.


@pytest.mark.parametrize(
    ("path", "indexes"),
    [
        pytest.param("reports/q1.pdf:evil.exe", [14], id="named stream"),
        pytest.param("reports/q1.pdf::$DATA", [14, 15], id="default data stream"),
        pytest.param("reports:hidden/q1.pdf", [7], id="stream on a folder"),
        pytest.param("ab:c", [2], id="colon after two letters"),
        pytest.param("1:c", [1], id="colon after a digit"),
        pytest.param("reports/file:evil", [12], id="colon after file inside a path"),
        pytest.param(
            "f\N{LATIN CAPITAL LETTER I WITH DOT ABOVE}le:evil",
            [4],
            id="colon after file with I WITH DOT ABOVE: not a file URL",
        ),
        pytest.param(
            "f\N{LATIN SMALL LETTER DOTLESS I}le:evil",
            [4],
            id="colon after file with DOTLESS I: not a file URL",
        ),
    ],
)
def test_validate_path_should_detect_alternate_data_streams(path: str, indexes: list[int]) -> None:
    expected = Left(
        value=[
            InjectionError(
                "NTFS alternate data stream detected",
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
    ("path", "index"),
    [
        pytest.param("C:\\reports\\q1.pdf:evil", 17, id="stream after a drive letter"),
        pytest.param(
            "\\\\?\\C:\\q1.pdf:evil", 13, id="stream after a drive behind a device prefix"
        ),
        pytest.param("file:q1.pdf:evil", 11, id="stream after file:"),
        pytest.param("FILE:q1.pdf:evil", 11, id="stream after FILE:"),
    ],
)
def test_validate_path_should_detect_alternate_data_streams_in_rooted_paths_apart(
    path: str, index: int
) -> None:
    expected = Left(
        value=[
            InjectionError(
                "Rooted path detected",
                hits=[ScanHit(index=0, char=path[0], codepoint=f"U+{ord(path[0]):04X}")],
            ),
            InjectionError(
                "NTFS alternate data stream detected",
                hits=[ScanHit(index=index, char=":", codepoint="U+003A")],
            ),
        ]
    )
    result = validate_path(path)
    assert_that(result, equal_to(expected))
