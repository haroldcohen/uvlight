import pytest
from hamcrest import assert_that, equal_to

from patdown import Either, InjectionError, Left, Right, ScanHit, validate

# Accepted text: validate returns Right.


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("some text", id="plain Latin text"),
        pytest.param("some other text", id="longer plain Latin text"),
    ],
)
def test_validate_should_accept_clean_latin_text(
    text: str,
) -> None:
    expected = Right(value=text)
    result: Either[list[InjectionError], str] = validate(text=text)
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    "path",
    [
        pytest.param("reports/2026/q1.pdf", id="relative path with slashes"),
        pytest.param("reports\\2026\\q1.pdf", id="relative path with backslashes"),
    ],
)
def test_validate_should_accept_clean_paths(path: str) -> None:
    result = validate(path)
    assert_that(result, equal_to(Right(value=path)))


# Detected attacks: validate returns Left.


def test_validate_should_detect_every_attack_in_the_text() -> None:
    expected = Left(
        value=[
            InjectionError(
                "Cyrillic homoglyphs detected",
                hits=[ScanHit(index=1, char="\N{CYRILLIC SMALL LETTER A}", codepoint="U+0430")],
            ),
            InjectionError(
                "Bidi spoofing detected",
                hits=[ScanHit(index=7, char="\N{RIGHT-TO-LEFT OVERRIDE}", codepoint="U+202E")],
            ),
            InjectionError(
                "Invisible character smuggling detected",
                hits=[ScanHit(index=13, char="\N{ZERO WIDTH SPACE}", codepoint="U+200B")],
            ),
        ]
    )
    result = validate(
        text="p\N{CYRILLIC SMALL LETTER A}ypal "
        "\N{RIGHT-TO-LEFT OVERRIDE}abc "
        "i\N{ZERO WIDTH SPACE}gnore"
    )
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    ("path", "index", "attack"),
    [
        pytest.param(
            "p\N{CYRILLIC SMALL LETTER A}ypal/q1.pdf",
            1,
            "Cyrillic homoglyphs detected",
            id="Cyrillic a in a folder name",
        ),
        pytest.param(
            "reports/\N{FULLWIDTH LATIN SMALL LETTER Q}1.pdf",
            8,
            "Fullwidth homoglyphs detected",
            id="fullwidth q in a file name",
        ),
        pytest.param(
            "reports/\N{MATHEMATICAL BOLD SMALL Q}1.pdf",
            8,
            "Math letter homoglyphs detected",
            id="bold math q in a file name",
        ),
        pytest.param(
            "reports/\N{LATIN SMALL LIGATURE FI}le.pdf",
            8,
            "ASCII folding homoglyphs detected",
            id="ligature fi in a file name",
        ),
        pytest.param(
            "reports/e\N{COMBINING ACUTE ACCENT}\N{COMBINING DOT BELOW}.pdf",
            10,
            "Misordered combining marks detected",
            id="dot below after acute in a file name",
        ),
        pytest.param(
            "q1\N{VARIATION SELECTOR-1}\N{VARIATION SELECTOR-2}.pdf",
            2,
            "Variation selector smuggling detected",
            id="two variation selectors in a file name",
        ),
        pytest.param(
            "q1\N{TAG LATIN SMALL LETTER X}.pdf",
            2,
            "Tag character smuggling detected",
            id="tag character in a file name",
        ),
        pytest.param(
            "invoice\N{RIGHT-TO-LEFT OVERRIDE}fdp.exe",
            7,
            "Bidi spoofing detected",
            id="RIGHT-TO-LEFT OVERRIDE showing invoiceexe.pdf",
        ),
        pytest.param(
            "admin\N{ZERO WIDTH SPACE}/config",
            5,
            "Invisible character smuggling detected",
            id="ZERO WIDTH SPACE making a lookalike folder",
        ),
        pytest.param(
            "q1.pdf\N{NULL}.exe",
            6,
            "Control character smuggling detected",
            id="NULL truncating the extension",
        ),
        pytest.param(
            "q1\U0000dcff.pdf",
            2,
            "Lone surrogates detected",
            id="surrogateescape byte in a file name",
        ),
        pytest.param(
            "\N{ZERO WIDTH NO-BREAK SPACE}q1.pdf",
            0,
            "Invisible character smuggling detected",
            id="leading BOM without its flag",
        ),
        pytest.param(
            "\N{MONGOLIAN LETTER A}\N{MONGOLIAN FREE VARIATION SELECTOR ONE}.pdf",
            1,
            "Variation selector smuggling detected",
            id="Mongolian selector without its flag",
        ),
    ],
)
def test_validate_should_detect_spoofing_and_smuggling(path: str, index: int, attack: str) -> None:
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
    result = validate(path)
    assert_that(result, equal_to(expected))


def test_validate_should_detect_every_attack_in_the_path() -> None:
    expected = Left(
        value=[
            InjectionError(
                "Cyrillic homoglyphs detected",
                hits=[ScanHit(index=4, char="\N{CYRILLIC SMALL LETTER A}", codepoint="U+0430")],
            ),
            InjectionError(
                "Path traversal detected",
                hits=[ScanHit(index=0, char=".", codepoint="U+002E")],
            ),
        ]
    )
    result = validate("../p\N{CYRILLIC SMALL LETTER A}ypal/q1.pdf")
    assert_that(result, equal_to(expected))
