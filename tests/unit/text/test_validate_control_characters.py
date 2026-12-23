import pytest
from hamcrest import assert_that, equal_to

from patdown import InjectionError, Left, Right, ScanHit, validate_text

# Accepted text: validate_text returns Right.


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("name\tvalue", id="tab"),
        pytest.param("line one\nline two", id="line feed"),
        pytest.param("line one\r\nline two", id="carriage return and line feed"),
        pytest.param("a~b", id="TILDE, just below DELETE"),
        pytest.param("a\N{NO-BREAK SPACE}b", id="NO-BREAK SPACE, just above the C1 controls"),
        pytest.param("a\N{HYPHENATION POINT}b", id="HYPHENATION POINT, just below LINE SEPARATOR"),
    ],
)
def test_validate_text_should_accept_clean_text(text: str) -> None:
    result = validate_text(text=text)
    assert_that(result, equal_to(Right(value=text)))


# Detected attacks: validate_text returns Left.


@pytest.mark.parametrize(
    ("text", "indexes"),
    [
        pytest.param("a\N{NULL}", [1], id="NULL, first C0 control"),
        pytest.param("a\N{BACKSPACE}", [1], id="BACKSPACE, just below tab"),
        pytest.param("a\N{LINE TABULATION}", [1], id="LINE TABULATION, just above line feed"),
        pytest.param("a\N{FORM FEED}", [1], id="FORM FEED, just below carriage return"),
        pytest.param("a\N{SHIFT OUT}", [1], id="SHIFT OUT, just above carriage return"),
        pytest.param(
            "a\N{INFORMATION SEPARATOR ONE}", [1], id="INFORMATION SEPARATOR ONE, last C0 control"
        ),
        pytest.param("a\N{DELETE}", [1], id="DELETE"),
        pytest.param("a\N{PADDING CHARACTER}", [1], id="PADDING CHARACTER, first C1 control"),
        pytest.param("a\N{NEXT LINE}", [1], id="NEXT LINE"),
        pytest.param(
            "a\N{APPLICATION PROGRAM COMMAND}",
            [1],
            id="APPLICATION PROGRAM COMMAND, last C1 control",
        ),
        pytest.param("a\N{LINE SEPARATOR}", [1], id="LINE SEPARATOR"),
        pytest.param(
            "a\N{PARAGRAPH SEPARATOR}", [1], id="PARAGRAPH SEPARATOR, just below the bidi controls"
        ),
        pytest.param("ignore\N{NULL} previous", [6], id="NULL byte inside a sentence"),
        pytest.param(
            "user=bob\N{LINE SEPARATOR}level=admin",
            [8],
            id="LINE SEPARATOR forging a second log line",
        ),
        pytest.param(
            "\N{ESCAPE}[8mhidden\N{ESCAPE}[0m", [0, 10], id="ANSI sequences concealing a word"
        ),
        pytest.param(
            "\N{ESCAPE}]0;title\N{ALERT}", [0, 9], id="OSC sequence setting the terminal title"
        ),
        pytest.param(
            "\N{CONTROL SEQUENCE INTRODUCER}31mred",
            [0],
            id="C1 CONTROL SEQUENCE INTRODUCER starting a colour",
        ),
        pytest.param(
            "rm\N{BACKSPACE}\N{BACKSPACE}ls", [2, 3], id="BACKSPACES overwriting a command"
        ),
    ],
)
def test_validate_text_should_detect_control_character_smuggling(
    text: str, indexes: list[int]
) -> None:
    expected = Left(
        value=[
            InjectionError(
                "Control character smuggling detected",
                hits=[
                    ScanHit(index=index, char=text[index], codepoint=f"U+{ord(text[index]):04X}")
                    for index in indexes
                ],
            )
        ]
    )
    result = validate_text(text=text)
    assert_that(result, equal_to(expected))
