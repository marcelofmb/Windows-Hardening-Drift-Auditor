"""Plain-English HTML dashboard rendering using Jinja2 with strict XSS autoescaping and inline SVG trends."""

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

from engine.paths import APP_ROOT, REPORTS_DIR, TEMPLATES_DIR, sanitize_hostname

DEFAULT_TEMPLATES_DIR = TEMPLATES_DIR
DEFAULT_TEMPLATE_NAME = "template.html"
DEFAULT_FLEET_TEMPLATE_NAME = "fleet_template.html"
DEFAULT_REPORTS_DIR = REPORTS_DIR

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


def build_trend_chart(history: list[dict[str, Any]] | None) -> dict[str, Any]:
    """Compute inline SVG coordinates (680x180) for a zero-JS compliance trend chart."""
    items = list(history or [])
    if not items:
        return {
            "has_points": False,
            "has_trend": False,
            "points": [],
            "polyline": "",
            "area_path": "",
            "delta": 0.0,
            "delta_label": "0.0%",
            "width": 680,
            "height": 180,
        }

    width = 680
    height = 180
    pad_left = 48
    pad_right = 24
    pad_top = 20
    pad_bottom = 36
    plot_w = width - pad_left - pad_right
    plot_h = height - pad_top - pad_bottom

    count = len(items)
    coords: list[dict[str, Any]] = []
    for idx, entry in enumerate(items):
        score = max(0.0, min(100.0, float(entry.get("score", 0.0))))
        if count == 1:
            x = pad_left + plot_w / 2.0
        else:
            x = pad_left + (idx / (count - 1)) * plot_w
        y = pad_top + (1.0 - score / 100.0) * plot_h
        coords.append(
            {
                "x": round(x, 1),
                "y": round(y, 1),
                "score": round(score, 1),
                "label": str(entry.get("label", "")),
                "timestamp": str(entry.get("timestamp", "")),
            }
        )

    polyline = " ".join(f"{pt['x']},{pt['y']}" for pt in coords)
    base_y = pad_top + plot_h
    if count >= 2:
        area_path = (
            f"M {coords[0]['x']},{base_y} "
            + " ".join(f"L {pt['x']},{pt['y']}" for pt in coords)
            + f" L {coords[-1]['x']},{base_y} Z"
        )
        delta = round(coords[-1]["score"] - coords[0]["score"], 1)
    else:
        area_path = ""
        delta = 0.0

    delta_label = f"+{delta:.1f}%" if delta > 0 else f"{delta:.1f}%"
    return {
        "has_points": True,
        "has_trend": count >= 2,
        "points": coords,
        "polyline": polyline,
        "area_path": area_path,
        "delta": delta,
        "delta_label": delta_label,
        "width": width,
        "height": height,
        "pad_left": pad_left,
        "pad_right": pad_right,
        "pad_top": pad_top,
        "base_y": base_y,
    }


def _score_theme(score: dict[str, Any]) -> str:
    """Map score rating to a CSS KPI card theme modifier."""
    rating = str(score.get("rating", "INCOMPLETE")).upper()
    return _RATING_TO_THEME.get(rating, "incomplete")


def _format_scan_file(scan_file: str | Path | None) -> str:
    """Format scan archive path relative to APP_ROOT when possible."""
    if scan_file is None:
        return "N/A"
    path_obj = Path(scan_file)
    try:
        return str(path_obj.resolve().relative_to(APP_ROOT))
    except ValueError:
        return str(path_obj)


def _create_env(templates_dir: Path) -> Any:
    if Environment is None or FileSystemLoader is None or select_autoescape is None:
        raise ReportError(
            "Jinja2 is not installed. Run 'pip install -r requirements.txt' first."
        )
    return Environment(
        loader=FileSystemLoader(str(templates_dir)),
        autoescape=select_autoescape(["html", "xml"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )


def render_html(
    report: dict[str, Any],
    templates_dir: Path = DEFAULT_TEMPLATES_DIR,
    template_name: str = DEFAULT_TEMPLATE_NAME,
    baseline_updated: bool = False,
) -> str:
    """Render the unified report dictionary into self-contained HTML."""
    templates_dir = Path(templates_dir)
    template_path = templates_dir / template_name
    if not template_path.is_file():
        raise ReportError(f"HTML report template not found: {template_path}")

    ordered = order_checks(list(report.get("checks", [])))
    attention_checks = [c for c in ordered if str(c.get("status", "")).upper() != "PASS"]
    passed_checks = [c for c in ordered if str(c.get("status", "")).upper() == "PASS"]
    trend_chart = build_trend_chart(report.get("history", []))

    try:
        env = _create_env(templates_dir)
        template = env.get_template(template_name)
        return template.render(
            report=report,
            attention_checks=attention_checks,
            passed_checks=passed_checks,
            score_theme=_score_theme(report.get("score", {})),
            baseline_updated=baseline_updated,
            scan_file_display=_format_scan_file(report.get("scan_file")),
            trend_chart=trend_chart,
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
        host_tag = sanitize_hostname(report.get("host", {}).get("hostname", ""))
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        candidate = reports_dir / f"report_{host_tag}_{stamp}.html"
        counter = 1
        while candidate.exists():
            candidate = reports_dir / f"report_{host_tag}_{stamp}_{counter}.html"
            counter += 1

        candidate.write_text(html_content, encoding="utf-8")
        return candidate
    except OSError as exc:
        raise ReportError(f"Unable to write HTML report in '{reports_dir}': {exc}") from exc


def render_fleet_html(
    fleet_report: dict[str, Any],
    templates_dir: Path = DEFAULT_TEMPLATES_DIR,
    template_name: str = DEFAULT_FLEET_TEMPLATE_NAME,
) -> str:
    """Render a multi-machine fleet posture report into self-contained HTML."""
    templates_dir = Path(templates_dir)
    template_path = templates_dir / template_name
    if not template_path.is_file():
        raise ReportError(f"Fleet HTML template not found: {template_path}")

    try:
        env = _create_env(templates_dir)
        template = env.get_template(template_name)
        return template.render(fleet=fleet_report)
    except (TemplateError, OSError) as exc:
        raise ReportError(f"Failed to render fleet HTML report: {exc}") from exc


def generate_fleet_report(
    fleet_report: dict[str, Any],
    reports_dir: Path = DEFAULT_REPORTS_DIR,
    templates_dir: Path = DEFAULT_TEMPLATES_DIR,
    template_name: str = DEFAULT_FLEET_TEMPLATE_NAME,
) -> Path:
    """Render and write a timestamped multi-machine fleet HTML dashboard."""
    html_content = render_fleet_html(
        fleet_report=fleet_report,
        templates_dir=templates_dir,
        template_name=template_name,
    )

    reports_dir = Path(reports_dir)
    try:
        reports_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        candidate = reports_dir / f"fleet_report_{stamp}.html"
        counter = 1
        while candidate.exists():
            candidate = reports_dir / f"fleet_report_{stamp}_{counter}.html"
            counter += 1

        candidate.write_text(html_content, encoding="utf-8")
        return candidate
    except OSError as exc:
        raise ReportError(f"Unable to write fleet HTML report in '{reports_dir}': {exc}") from exc
