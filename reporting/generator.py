"""Plain-English HTML report rendering using Jinja2 with strict XSS autoescaping."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    from jinja2 import Environment, FileSystemLoader, TemplateError, select_autoescape
except ImportError:  # pragma: no cover - handled cleanly at render time
    Environment = None  # type: ignore[assignment]
    FileSystemLoader = None  # type: ignore[assignment]
    TemplateError = Exception  # type: ignore[assignment,misc]
    select_autoescape = None  # type: ignore[assignment]

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_TEMPLATES_DIR = Path(__file__).resolve().parent
DEFAULT_TEMPLATE_NAME = "template.html"
DEFAULT_REPORTS_DIR = PROJECT_ROOT / "reports"

_SEVERITY_RANK = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
}

_RATING_TO_THEME = {
    "EXCELLENT": "excellent",
    "GOOD": "good",
    "FAIR": "fair",
    "POOR": "poor",
    "INCOMPLETE": "incomplete",
}


class ReportError(RuntimeError):
    """Raised when HTML dashboard rendering or writing fails."""


def order_checks(checks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Order findings so REGRESSION and FAIL appear first, then ERROR, then PASS."""

    def _sort_key(check: dict[str, Any]) -> tuple[int, int, str]:
        status = str(check.get("status", "ERROR")).upper()
        drift_status = str(check.get("drift_status", "NO_BASELINE")).upper()
        severity = str(check.get("severity", "MEDIUM")).upper()
        check_id = str(check.get("check_id", ""))

        if drift_status == "REGRESSION" and status == "FAIL":
            bucket = 0
        elif drift_status == "REGRESSION":
            bucket = 1
        elif status == "FAIL":
            bucket = 2
        elif status == "ERROR":
            bucket = 3
        elif status == "PASS" and drift_status == "IMPROVEMENT":
            bucket = 4
        else:
            bucket = 5

        return (bucket, _SEVERITY_RANK.get(severity, 4), check_id)

    return sorted(checks, key=_sort_key)


def _score_theme(score: dict[str, Any]) -> str:
    """Map score rating to a CSS KPI card theme modifier."""
    rating = str(score.get("rating", "INCOMPLETE")).upper()
    return _RATING_TO_THEME.get(rating, "incomplete")


def _format_scan_file(scan_file: str | Path | None) -> str:
    """Format scan archive path relative to PROJECT_ROOT when possible."""
    if scan_file is None:
        return "N/A"
    path_obj = Path(scan_file)
    try:
        return str(path_obj.resolve().relative_to(PROJECT_ROOT))
    except ValueError:
        return str(path_obj)


def render_html(
    report: dict[str, Any],
    templates_dir: Path = DEFAULT_TEMPLATES_DIR,
    template_name: str = DEFAULT_TEMPLATE_NAME,
    baseline_updated: bool = False,
) -> str:
    """Render the unified report dictionary into self-contained HTML."""
    if Environment is None or FileSystemLoader is None or select_autoescape is None:
        raise ReportError(
            "Jinja2 is not installed. Run 'pip install -r requirements.txt' first."
        )

    templates_dir = Path(templates_dir)
    template_path = templates_dir / template_name
    if not template_path.is_file():
        raise ReportError(f"HTML report template not found: {template_path}")

    ordered = order_checks(list(report.get("checks", [])))
    attention_checks = [c for c in ordered if str(c.get("status", "")).upper() != "PASS"]
    passed_checks = [c for c in ordered if str(c.get("status", "")).upper() == "PASS"]

    try:
        env = Environment(
            loader=FileSystemLoader(str(templates_dir)),
            autoescape=select_autoescape(["html", "xml"]),
            trim_blocks=True,
            lstrip_blocks=True,
        )
        template = env.get_template(template_name)
        return template.render(
            report=report,
            attention_checks=attention_checks,
            passed_checks=passed_checks,
            score_theme=_score_theme(report.get("score", {})),
            baseline_updated=baseline_updated,
            scan_file_display=_format_scan_file(report.get("scan_file")),
        )
    except (TemplateError, OSError) as exc:
        raise ReportError(f"Failed to render HTML report: {exc}") from exc


def generate_html_report(
    report: dict[str, Any],
    reports_dir: Path = DEFAULT_REPORTS_DIR,
    templates_dir: Path = DEFAULT_TEMPLATES_DIR,
    template_name: str = DEFAULT_TEMPLATE_NAME,
    baseline_updated: bool = False,
) -> Path:
    """Render and write a timestamped HTML dashboard report under reports/."""
    html_content = render_html(
        report=report,
        templates_dir=templates_dir,
        template_name=template_name,
        baseline_updated=baseline_updated,
    )

    reports_dir = Path(reports_dir)
    try:
        reports_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        candidate = reports_dir / f"report_{stamp}.html"
        counter = 1
        while candidate.exists():
            candidate = reports_dir / f"report_{stamp}_{counter}.html"
            counter += 1

        candidate.write_text(html_content, encoding="utf-8")
        return candidate
    except OSError as exc:
        raise ReportError(f"Unable to write HTML report in '{reports_dir}': {exc}") from exc
