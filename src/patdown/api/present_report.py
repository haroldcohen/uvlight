from collections.abc import Callable

from patdown.api.create_report import create_report
from patdown.core.injection_error import InjectionError
from patdown.core.report import Report

__all__ = ["ReportView", "present_report"]

type ReportView = Callable[[Report], str]


def present_report(text: str, errors: list[InjectionError], view: ReportView) -> str:
    return view(create_report(text, errors))
