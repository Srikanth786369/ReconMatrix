"""Renders the dashboard report: a small self-contained ``report.html`` shell plus one
lazy-loaded ``data/<section>.js`` shard per heavy table.

Why the split: the previous report server-rendered every row (all subdomains, all URLs,
…) directly into ``report.html``, so a 12k-URL scan produced a 4MB+ HTML file and a big
scan could blow past the 20MB budget. Now ``report.html`` carries only the shell, the
inlined CSS/JS app, and a *small* boot payload (scan meta + aggregates for the charts).
Each heavy section lives in its own JSONP-style shard and is fetched on demand via an
injected ``<script>`` tag — which, unlike ``fetch()``, works when the report is opened
straight off disk over ``file://``. Screenshots and raw responses are never embedded, only
referenced by relative path.

All scan-derived strings are serialized through :func:`_safe_json`, which escapes ``<``,
``>``, ``&`` and the JS line separators so a hostile page title or header can neither
break out of the ``<script>`` context nor inject markup.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

_TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"

_JS_ESCAPES = {
    ord("<"): "\\u003c",
    ord(">"): "\\u003e",
    ord("&"): "\\u0026",
    0x2028: "\\u2028",
    0x2029: "\\u2029",
}


def _safe_json(value: Any) -> str:
    """JSON-encode ``value`` for safe embedding inside an HTML ``<script>`` element."""
    return json.dumps(value, ensure_ascii=False, default=str).translate(_JS_ESCAPES)


def export_html(dashboard: dict[str, Any], path: Path) -> None:
    """Write ``report.html`` (shell) and its ``data/*.js`` shards next to it.

    ``dashboard`` is the two-tier payload from :func:`reporting.dashboard.build_dashboard`
    (``{"boot": ..., "sections": ...}``).
    """
    reports_dir = path.parent
    reports_dir.mkdir(parents=True, exist_ok=True)

    boot = dashboard.get("boot", {})
    sections = dashboard.get("sections", {})

    data_dir = reports_dir / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    for key, value in sections.items():
        shard = data_dir / f"{key}.js"
        shard.write_text(f"window.__RF.load({_safe_json(key)}, {_safe_json(value)});\n")

    css = (_TEMPLATES_DIR / "static" / "css" / "report.css").read_text()
    js = (_TEMPLATES_DIR / "static" / "js" / "report.js").read_text()

    env = Environment(
        loader=FileSystemLoader(str(_TEMPLATES_DIR)),
        autoescape=select_autoescape(["html"]),
    )
    template = env.get_template("report.html")
    rendered = template.render(
        boot_json=_safe_json(boot),
        inline_css=css,
        inline_js=js,
        target=boot.get("meta", {}).get("scan", {}).get("target") or "report",
        status=boot.get("meta", {}).get("scan", {}).get("status") or "",
    )
    path.write_text(rendered)
