import subprocess

from hamcrest import assert_that, contains_string, equal_to


def test_reveal_should_report_an_attack_in_a_text_passed_as_an_argument() -> None:
    result = subprocess.run(
        ["uvlight", "reveal", "../../etc/passwd"], capture_output=True, text=True, check=False
    )

    assert_that(result.stdout, contains_string("Path traversal detected"))
    assert_that(result.returncode, equal_to(1))


def test_reveal_should_report_an_attack_in_a_text_passed_through_standard_input() -> None:
    result = subprocess.run(
        ["uvlight", "reveal", "-"],
        input="../../etc/passwd",
        capture_output=True,
        text=True,
        check=False,
    )

    assert_that(result.stdout, contains_string("Path traversal detected"))
    assert_that(result.returncode, equal_to(1))


def test_reveal_should_report_no_attack_when_allowing_legitimate_characters() -> None:
    result = subprocess.run(
        [
            "uvlight",
            "reveal",
            "--allow",
            "colons",
            "--allow",
            "trailing-dots-and-spaces",
            "Note: see you tomorrow.",
        ],
        capture_output=True,
        text=True,
        check=False,
    )

    assert_that(result.stdout, equal_to("No attack patterns found.\n"))
    assert_that(result.returncode, equal_to(0))


def test_uvlight_should_report_wrong_usage_when_the_command_is_missing() -> None:
    result = subprocess.run(["uvlight"], capture_output=True, text=True, check=False)

    assert_that(result.stderr, contains_string("the following arguments are required: command"))
    assert_that(result.returncode, equal_to(2))
