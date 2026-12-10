"""Renders the next-stage vulnerability dashboard from the SQLite DB.

Writes ``<nextstage workspace>/reports/vuln_report.html`` plus machine-readable
``vuln_report.json``. The HTML is self-contained (template + inlined CSS/JS lives in
``templates/report.html``) so a hunter can zip or email the single file.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from reconmatrix.nextstage.db import NextStageDB
from reconmatrix.nextstage.workspace import NextStageWorkspace

_TEMPLATE_PATH = Path(__file__).parent / "templates" / "report.html"
_JS_ESCAPES = {
    ord("<"): "\\u003c",
    ord(">"): "\\u003e",
    ord("&"): "\\u0026",
    0x2028: "\\u2028",
    0x2029: "\\u2029",
}


def _safe_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, default=str).translate(_JS_ESCAPES)


def generate(
    workspace: NextStageWorkspace, target: str, *, theme: str = "auto"
) -> Path:
    """Build both report formats and return the HTML path.

    ``theme`` seeds the dashboard's initial theme (``auto`` follows the OS, ``light``
    or ``dark`` pins it); the viewer can still flip it at runtime via the header button.
    """
    db = NextStageDB(workspace.db_path)
    try:
        findings = db.list_findings()
        runs = db.list_runs()
        meta = {
            "target": target,
            "scan_id": db.get_meta("scan_id") or "",
            "started_at": db.get_meta("started_at") or "",
            "finished_at": db.get_meta("finished_at") or "",
            "aggressive": db.get_meta("aggressive") == "1",
            "theme": theme if theme in ("auto", "light", "dark") else "auto",
        }
    finally:
        db.close()

    workspace.reports_dir.mkdir(parents=True, exist_ok=True)

    # JSON view — everything, for pipelines / another tool / a hunter's own grep.
    json_path = workspace.reports_dir / "vuln_report.json"
    json_path.write_text(
        json.dumps(
            {"meta": meta, "findings": findings, "runs": runs},
            indent=2,
            default=str,
        )
    )

    # HTML view — the dashboard.
    html_path = workspace.reports_dir / "vuln_report.html"
    template = _TEMPLATE_PATH.read_text()
    initial_theme_attr = (
        f'data-theme="{meta["theme"]}"' if meta["theme"] in ("light", "dark") else ""
    )
    rendered = (
        template
        .replace("{{ target }}", _html_escape(str(meta["target"])))
        .replace("{{ boot_json|safe }}", _safe_json(meta))
        .replace("{{ findings_json|safe }}", _safe_json(findings))
        .replace("{{ runs_json|safe }}", _safe_json(runs))
        .replace("{{ inline_css|safe }}", "")  # self-contained template already has styles
        .replace("{{ inline_js|safe }}", "")
        .replace('data-theme="dark"', initial_theme_attr or "")
    )
    html_path.write_text(rendered)
    return html_path


def _html_escape(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )
