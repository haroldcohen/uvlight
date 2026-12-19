import pytest
from hamcrest import assert_that, equal_to

from patdown import InjectionError, Left, Right, ScanHit, validate_path

# Accepted paths: validate_path returns Right.


@pytest.mark.parametrize(
    "path",
    [
        pytest.param("reports/1\N{FRACTION SLASH}2.pdf", id="FRACTION SLASH"),
        pytest.param("reports/a\N{DIVISION SLASH}b.pdf", id="DIVISION SLASH"),
        pytest.param("reports/a\N{SET MINUS}b.pdf", id="SET MINUS"),
        pytest.param("reports/a\N{BIG SOLIDUS}b.pdf", id="BIG SOLIDUS"),
        pytest.param("reports/a\N{BIG REVERSE SOLIDUS}b.pdf", id="BIG REVERSE SOLIDUS"),
        pytest.param("reports/wait\N{HORIZONTAL ELLIPSIS}.pdf", id="HORIZONTAL ELLIPSIS"),
    ],
)
def test_validate_path_should_accept_lookalikes_nfkc_leaves_alone(path: str) -> None:
    result = validate_path(path)
    assert_that(result, equal_to(Right(value=path)))


# Detected attacks: validate_path returns Left.


@pytest.mark.parametrize(
    ("path", "indexes"),
    [
        pytest.param("report\N{FULLWIDTH FULL STOP}pdf", [6], id="FULLWIDTH FULL STOP"),
        pytest.param("report\N{SMALL FULL STOP}pdf", [6], id="SMALL FULL STOP"),
        pytest.param("report\N{ONE DOT LEADER}pdf", [6], id="ONE DOT LEADER"),
        pytest.param("\N{TWO DOT LEADER}/etc/passwd", [0], id="TWO DOT LEADER"),
        pytest.param(
            "\N{PRESENTATION FORM FOR VERTICAL TWO DOT LEADER}/etc/passwd",
            [0],
            id="PRESENTATION FORM FOR VERTICAL TWO DOT LEADER",
        ),
        pytest.param("reports\N{FULLWIDTH SOLIDUS}q1.pdf", [7], id="FULLWIDTH SOLIDUS"),
        pytest.param(
            "reports\N{FULLWIDTH REVERSE SOLIDUS}q1.pdf", [7], id="FULLWIDTH REVERSE SOLIDUS"
        ),
        pytest.param("reports\N{SMALL REVERSE SOLIDUS}q1.pdf", [7], id="SMALL REVERSE SOLIDUS"),
        pytest.param(
            "\N{FULLWIDTH FULL STOP}\N{FULLWIDTH FULL STOP}\N{FULLWIDTH SOLIDUS}etc",
            [0, 1, 2],
            id="fullwidth parent segment",
        ),
    ],
)
def test_validate_path_should_detect_dot_and_slash_homoglyphs(
    path: str, indexes: list[int]
) -> None:
    expected = Left(
        value=[
            InjectionError(
                "Dot and slash homoglyphs detected",
                hits=[
                    ScanHit(index=index, char=path[index], codepoint=f"U+{ord(path[index]):04X}")
                    for index in indexes
                ],
            )
        ]
    )
    result = validate_path(path)
    assert_that(result, equal_to(expected))
