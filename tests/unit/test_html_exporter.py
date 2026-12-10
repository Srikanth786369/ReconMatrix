"""Regression tests for the dashboard HTML exporter.

Two invariants matter for the shell + lazy-shard architecture:

1. The inlined CSS/JS app must not be HTML-escaped (that would silently break the
   report's theming and routing).
2. Scan-derived strings (host titles, headers) now live in the ``data/*.js`` shards, not
   in ``report.html``. They must be serialized so a hostile value can neither break out of
   the ``<script>`` context nor inject markup — i.e. ``<`` / ``>`` are ``\\u003c`` /
   ``\\u003e``, never raw.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from reconmatrix.reporting.dashboard import build_dashboard
from reconmatrix.reporting.exporters.html_exporter import export_html

_DATA: dict[str, Any] = {
    "scan": {
        "id": "abc123",
        "target": "example.com",
        "status": "completed",
        "started_at": "2026-01-01T00:00:00+00:00",
        "finished_at": "2026-01-01T00:05:00+00:00",
    },
    "stats": {"subdomains": 1, "live_hosts": 1, "urls": 0},
    "subdomains": [{"name": "www.example.com", "source_plugins": ["subfinder"], "tags": []}],
    "hosts": [
        {
            "url": "https://www.example.com",
            "is_live": True,
            "status_code": 200,
            "title": "<script>alert(1)</script>",
            "ip_address": "1.2.3.4",
            "response_time_ms": None,
            "methods": ["GET"],
            "headers": {"Server": "nginx", "Set-Cookie": "PHPSESSID=abc"},
        }
    ],
    "ips": [],
    "dns_records": {},
    "ports": [],
    "services": [],
    "technologies": [],
    "waf": [],
    "urls": [],
    "classified_urls": {},
    "directories": [],
    "javascript_files": [],
    "javascript_endpoints": [],
    "findings": [],
    "screenshots": [],
    "whois": [],
    "plugin_runs": [],
}


def _export(tmp_path: Path) -> Path:
    out = tmp_path / "report.html"
    export_html(build_dashboard(_DATA), out)
    return out


def test_inline_css_and_js_are_not_html_escaped(tmp_path: Path) -> None:
    content = _export(tmp_path).read_text()
    # If autoescape ever gets re-applied to inline_css/inline_js, quotes turn into
    # &#34; and the CSS/JS becomes syntactically broken.
    assert 'data-theme="dark"' in content
    assert content.count("&#34;") == 0
    assert '"use strict"' in content
    assert "window.__RF_BOOT" in content


def test_report_html_stays_a_small_shell(tmp_path: Path) -> None:
    out = _export(tmp_path)
    # Heavy per-section data must live in shards, not in the HTML shell.
    assert (out.parent / "data" / "hosts.js").exists()
    assert (out.parent / "data" / "urls.js").exists()
    # The host title never reaches the HTML shell at all.
    assert "alert(1)" not in out.read_text()


def test_scan_derived_fields_are_safely_encoded_in_shards(tmp_path: Path) -> None:
    out = _export(tmp_path)
    hosts_shard = (out.parent / "data" / "hosts.js").read_text()
    # The malicious title is present as data but never as a live <script> element:
    # angle brackets are unicode-escaped so it can't break out of the shard's script.
    assert "<script>alert(1)</script>" not in hosts_shard
    assert "\\u003cscript\\u003e" in hosts_shard
    assert "</script>" not in hosts_shard
