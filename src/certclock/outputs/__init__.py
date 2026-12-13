"""Write every report artifact into one directory."""

from __future__ import annotations

import json
from pathlib import Path

from certclock.models import Report
from certclock.notify_state import NotificationChange
from certclock.outputs.checkmk import render_checkmk
from certclock.outputs.html_report import render_html
from certclock.outputs.ics import render_ics
from certclock.outputs.markdown import render_markdown
from certclock.outputs.prometheus import render_prometheus
from certclock.outputs.tabular import render_csv, render_json
from certclock.outputs.webhook import preview_document


def report_paths(output_dir: str | Path) -> dict[str, Path]:
    directory = Path(output_dir)
    return {
        "html": directory / "index.html",
        "ics": directory / "calendar.ics",
        "checkmk": directory / "checkmk.out",
        "prometheus": directory / "certclock.prom",
        "json": directory / "inventory.json",
        "csv": directory / "inventory.csv",
        "markdown": directory / "report.md",
        "webhook_preview": directory / "webhook-preview.json",
    }


def write_reports(
    report: Report,
    output_dir: str | Path,
    *,
    markdown_limit: int | None = 50,
    webhook_changes: list[NotificationChange] | None = None,
) -> dict[str, Path]:
    directory = Path(output_dir)
    files = report_paths(directory)
    directory.mkdir(parents=True, exist_ok=True)
    files["html"].write_text(render_html(report), encoding="utf-8")
    files["ics"].write_text(render_ics(report), encoding="utf-8", newline="")
    files["checkmk"].write_text(render_checkmk(report), encoding="utf-8")
    files["prometheus"].write_text(render_prometheus(report), encoding="utf-8")
    files["json"].write_text(render_json(report), encoding="utf-8")
    files["csv"].write_text(render_csv(report), encoding="utf-8")
    files["markdown"].write_text(
        render_markdown(report, limit=markdown_limit), encoding="utf-8"
    )
    files["webhook_preview"].write_text(
        json.dumps(preview_document(report, changes=webhook_changes), indent=2) + "\n",
        encoding="utf-8",
    )
    return files
