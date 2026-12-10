"""Writes a plain-Markdown summary of the scan — readable in a terminal or GitHub."""

from __future__ import annotations

from pathlib import Path
from typing import Any


def export_markdown(data: dict[str, Any], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    scan = data.get("scan") or {}
    stats = data["stats"]

    lines = [
        f"# ReconMatrix Recon Report — {scan.get('target', 'unknown target')}",
        "",
        f"- Scan ID: `{scan.get('id', '')}`",
        f"- Status: **{scan.get('status', '')}**",
        f"- Started: {scan.get('started_at', '')}",
        f"- Finished: {scan.get('finished_at', '')}",
        "",
        "## Statistics",
        "",
        "| Metric | Count |",
        "|---|---|",
    ]
    lines += [f"| {key.replace('_', ' ').title()} | {value} |" for key, value in stats.items()]

    lines += ["", "## Subdomains", "", "| Name | Sources |", "|---|---|"]
    lines += [
        f"| {s['name']} | {', '.join(sorted(s.get('source_plugins', [])))} |"
        for s in data["subdomains"]
    ]

    lines += ["", "## Live Hosts", "", "| URL | Status | Title | IP |", "|---|---|---|---|"]
    lines += [
        f"| {h['url']} | {h.get('status_code', '')} | "
        f"{(h.get('title') or '').replace('|', '/')} | {h.get('ip_address', '')} |"
        for h in data["hosts"]
        if h.get("is_live")
    ]

    if data.get("ports"):
        lines += ["", "## Open Ports", "", "| IP | Port | Protocol | State |", "|---|---|---|---|"]
        lines += [
            f"| {p['ip_address']} | {p['port_number']} | {p['protocol']} | {p['state']} |"
            for p in data["ports"]
        ]

    if data.get("services"):
        lines += ["", "## Services", ""]
        lines += ["| IP:Port | Service | Product | Version |", "|---|---|---|---|"]
        lines += [
            f"| {s['ip_address']}:{s['port_number']} | {s.get('service_name') or ''} | "
            f"{s.get('product') or ''} | {s.get('version') or ''} |"
            for s in data["services"]
        ]

    if data.get("technologies"):
        lines += ["", "## Technologies", "", "| Host | Name | Version |", "|---|---|---|"]
        lines += [
            f"| {t['host_url']} | {t['name']} | {t.get('version') or ''} |"
            for t in data["technologies"]
        ]

    if data.get("waf"):
        lines += ["", "## WAF Detection", "", "| Host | Detected | Name |", "|---|---|---|"]
        lines += [
            f"| {w['host_url']} | {w['detected']} | {w.get('name') or ''} |" for w in data["waf"]
        ]

    if data.get("directories"):
        lines += ["", "## Discovered Directories", "", "| URL | Status |", "|---|---|"]
        lines += [f"| {d['url']} | {d.get('status_code') or ''} |" for d in data["directories"]]

    if data.get("javascript_endpoints"):
        lines += ["", "## JavaScript Endpoints", ""]
        lines += ["| Category | Endpoint | Source |", "|---|---|---|"]
        lines += [
            f"| {e['category']} | {e['endpoint']} | {e['source_url']} |"
            for e in data["javascript_endpoints"]
        ]

    if data.get("findings"):
        lines += ["", "## Interesting Findings", "", "| Type | Evidence | Note |", "|---|---|---|"]
        lines += [
            f"| {f['finding_type']} | {f['evidence']} | {(f.get('note') or '').replace('|', '/')} |"
            for f in data["findings"]
        ]

    if data.get("whois"):
        lines += ["", "## WHOIS", ""]
        lines += ["| Domain | Registrar | Created | Expires |", "|---|---|---|---|"]
        lines += [
            f"| {w['domain']} | {w.get('registrar') or ''} | {w.get('created_date') or ''} | "
            f"{w.get('expiry_date') or ''} |"
            for w in data["whois"]
        ]

    if data.get("screenshots"):
        lines += ["", "## Screenshots", ""]
        lines += [f"- {s['host_url']} → `{s['file_path']}`" for s in data["screenshots"]]

    path.write_text("\n".join(lines) + "\n")
