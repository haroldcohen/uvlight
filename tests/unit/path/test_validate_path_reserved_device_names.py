import pytest
from hamcrest import assert_that, equal_to

from patdown import InjectionError, Left, Right, ScanHit, validate_path

# Accepted paths: validate_path returns Right.


@pytest.mark.parametrize(
    "path",
    [
        pytest.param("reports/console.pdf", id="name starting with con"),
        pytest.param("nullable/q1.pdf", id="folder starting with null"),
        pytest.param("reports/my-aux.pdf", id="name ending with aux"),
        pytest.param("reports/com10.txt", id="COM with two digits"),
        pytest.param("reports/lpt.txt", id="LPT without a digit"),
    ],
)
def test_validate_path_should_accept_names_close_to_device_names(path: str) -> None:
    result = validate_path(path)
    assert_that(result, equal_to(Right(value=path)))


# Detected attacks: validate_path returns Left.


@pytest.mark.parametrize(
    ("path", "indexes"),
    [
        pytest.param("CON", [0], id="CON alone"),
        pytest.param("reports/con.txt", [8], id="con with an extension"),
        pytest.param("reports\\Nul", [8], id="Nul after a backslash"),
        pytest.param("nul/q1.pdf", [0], id="NUL as a folder"),
        pytest.param("nul\\q1.pdf", [0], id="NUL as a folder before a backslash"),
        pytest.param("reports/aux.tar.gz", [8], id="AUX with two extensions"),
        pytest.param("reports/PRN .txt", [8], id="PRN with a space before the extension"),
        pytest.param("reports/COM1", [8], id="COM1"),
        pytest.param("reports/com0.txt", [8], id="COM0"),
        pytest.param("reports/lpt9.txt", [8], id="LPT9"),
        pytest.param("reports/COM\N{SUPERSCRIPT ONE}", [8], id="COM with SUPERSCRIPT ONE"),
        pytest.param("reports/COM\N{SUPERSCRIPT TWO}", [8], id="COM with SUPERSCRIPT TWO"),
        pytest.param("reports/LPT\N{SUPERSCRIPT THREE}.txt", [8], id="LPT with SUPERSCRIPT THREE"),
        pytest.param("reports/CONIN$", [8], id="CONIN$"),
        pytest.param(
            "reports/con\N{LATIN SMALL LETTER DOTLESS I}n$", [8], id="CONIN$ with a DOTLESS I"
        ),
        pytest.param("reports/conout$.txt", [8], id="CONOUT$ with an extension"),
        pytest.param("con/nul", [0, 4], id="two device names"),
    ],
)
def test_validate_path_should_detect_reserved_device_names(path: str, indexes: list[int]) -> None:
    expected = Left(
        value=[
            InjectionError(
                "Reserved device name detected",
                hits=[
                    ScanHit(index=index, char=path[index], codepoint=f"U+{ord(path[index]):04X}")
                    for index in indexes
                ],
            )
        ]
    )
    result = validate_path(path)
    assert_that(result, equal_to(expected))
