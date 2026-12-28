import pytest
from hamcrest import assert_that, equal_to

from patdown.core.detection.encoding.percent_encoding import (
    PercentDecodedText,
    decode_percent_encoding,
)
from patdown.core.scan_hit import ScanHit

# Accepted paths: decode_percent_encoding finds no malformed run.


@pytest.mark.parametrize(
    "path",
    [
        pytest.param("reports/q1.pdf", id="no percent sign at all"),
        pytest.param("100%.pdf", id="percent sign before a dot"),
        pytest.param("q1%zz.pdf", id="percent sign before non-hex letters"),
        pytest.param("q1%2.pdf", id="percent sign before one hex digit"),
    ],
)
def test_decode_percent_encoding_should_accept_paths_without_escapes_unchanged(
    path: str,
) -> None:
    expected = PercentDecodedText(
        original=path, text=path, origins=tuple(range(len(path))), malformed=()
    )
    result = decode_percent_encoding(path)
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    ("path", "decoded", "origins"),
    [
        pytest.param(
            "q1%20draft.pdf", "q1 draft.pdf", (0, 1, 2, *range(5, 14)), id="encoded space"
        ),
        pytest.param(
            "caf%C3%A9.pdf",
            "caf\N{LATIN SMALL LETTER E WITH ACUTE}.pdf",
            (0, 1, 2, 3, *range(9, 13)),
            id="two escapes decode to one e with acute accent",
        ),
        pytest.param("%2e%2E", "..", (0, 0), id="escapes in small letters and capitals"),
        pytest.param("%252e%252e%252fetc", "../etc", (0, 0, 0, 15, 16, 17), id="double encoded"),
        pytest.param("%25252e", ".", (0,), id="triple encoded"),
        pytest.param("100%2525", "100%", (0, 1, 2, 3), id="double encoded percent sign"),
    ],
)
def test_decode_percent_encoding_should_accept_escapes_decoded_until_none_is_left(
    path: str, decoded: str, origins: tuple[int, ...]
) -> None:
    expected = PercentDecodedText(original=path, text=decoded, origins=origins, malformed=())
    result = decode_percent_encoding(path)
    assert_that(result, equal_to(expected))


# Detected attacks: decode_percent_encoding reports each malformed run, leaves it
# as it is and decodes the rest.


@pytest.mark.parametrize(
    ("path", "index"),
    [
        pytest.param("%c0%ae%c0%ae/etc", 0, id="overlong dots"),
        pytest.param("..%c0%afetc", 2, id="overlong slash"),
        pytest.param("q1%ff.pdf", 2, id="byte that never starts a character"),
        pytest.param("q1%e2%80.pdf", 2, id="character cut short"),
    ],
)
def test_decode_percent_encoding_should_detect_runs_that_are_not_utf_8(
    path: str, index: int
) -> None:
    expected = PercentDecodedText(
        original=path,
        text=path,
        origins=tuple(range(len(path))),
        malformed=(ScanHit(index=index, char="%", codepoint="U+0025"),),
    )
    result = decode_percent_encoding(path)
    assert_that(result, equal_to(expected))


@pytest.mark.parametrize(
    ("path", "decoded", "origins"),
    [
        pytest.param(
            "%25c0%25ae/etc",
            "%c0%ae/etc",
            (0, 3, 4, 5, 8, 9, 10, 11, 12, 13),
            id="double encoded overlong dot",
        ),
        pytest.param("%ff/%2e%2e", "%ff/..", (0, 1, 2, 3, 4, 4), id="the rest decoded"),
        pytest.param("%ff/%252e", "%ff/.", (0, 1, 2, 3, 4), id="reported once over several passes"),
    ],
)
def test_decode_percent_encoding_should_detect_malformed_runs_and_decode_the_rest(
    path: str, decoded: str, origins: tuple[int, ...]
) -> None:
    expected = PercentDecodedText(
        original=path,
        text=decoded,
        origins=origins,
        malformed=(ScanHit(index=0, char="%", codepoint="U+0025"),),
    )
    result = decode_percent_encoding(path)
    assert_that(result, equal_to(expected))
