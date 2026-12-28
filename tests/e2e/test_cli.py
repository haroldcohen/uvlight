import subprocess

from hamcrest import assert_that, contains_string, equal_to


def test_check_should_report_an_attack_in_a_text_passed_as_an_argument() -> None:
    result = subprocess.run(
        ["patdown", "check", "../../etc/passwd"], capture_output=True, text=True, check=False
    )

    assert_that(result.stdout, contains_string("Path traversal detected"))
    assert_that(result.returncode, equal_to(1))


def test_check_should_report_an_attack_in_a_text_passed_through_standard_input() -> None:
    result = subprocess.run(
        ["patdown", "check", "-"],
        input="../../etc/passwd",
        capture_output=True,
        text=True,
        check=False,
    )

    assert_that(result.stdout, contains_string("Path traversal detected"))
    assert_that(result.returncode, equal_to(1))
