"""Plain-English HTML dashboard report generator package."""

from reporting.generator import (
    ReportError,
    generate_html_report,
    order_checks,
    render_html,
)

__all__ = [
    "ReportError",
    "generate_html_report",
    "order_checks",
    "render_html",
]
