from collections.abc import Callable

from uvlight.core.injection_error import InjectionError
from uvlight.core.reporting.create_report import create_report
from uvlight.core.reporting.report import Report

__all__ = ["ReportView", "present_report"]

type ReportView = Callable[[Report], str]


def present_report(text: str, errors: list[InjectionError], view: ReportView) -> str:
    return view(create_report(text, errors))
