"""Collects everything a scan produced into one JSON-safe structure, then hands it to
each format-specific exporter. All exporters read from this single structure so
report.json/html/csv/md never drift from each other.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from reconmatrix import package_version
from reconmatrix.application.services.risk_model import finding_severity
from reconmatrix.core.enums import Severity
from reconmatrix.infrastructure.persistence.repositories.bundle import RepositoryBundle
from reconmatrix.infrastructure.workspace.workspace import Workspace
from reconmatrix.reporting.aggregations import partition_findings
from reconmatrix.reporting.dashboard import build_dashboard
from reconmatrix.reporting.exporters.csv_exporter import export_csv
from reconmatrix.reporting.exporters.html_exporter import export_html
from reconmatrix.reporting.exporters.json_exporter import export_json
from reconmatrix.reporting.exporters.markdown_exporter import export_markdown
from reconmatrix.reporting.exporters.pdf_exporter import export_pdf
from reconmatrix.reporting.exporters.xml_exporter import export_xml
from reconmatrix.reporting.historical import write_historical_diff
from reconmatrix.reporting.llm_export import LlmExporter
from reconmatrix.reporting.recon_export import build_recon_export, write_recon_export


class ReportGenerator:
    def __init__(self, workspace: Workspace, repos: RepositoryBundle, scan_id: str) -> None:
        self._workspace = workspace
        self._repos = repos
        self._scan_id = scan_id

    def collect(self) -> dict[str, Any]:
        """Public accessor for the collected scan data — used by the ``stats``/``api``
        CLI commands to read a finished scan's data straight from its DB."""
        return self._collect()

    def generate_all(self, *, historical_diff: bool = True) -> None:
        data = self._collect()
        reports_dir = self._workspace.reports_dir
        # Scan-over-scan diff vs. the previous scan of this target (writes next-stage/diff.md
        # + reports/diff.json). None when this is the target's first scan or when disabled.
        historical = write_historical_diff(self._workspace, data) if historical_diff else None
        if historical is not None:
            data["historical"] = historical
        dashboard = build_dashboard(data)
        export_json(data, reports_dir / "report.json")
        export_csv(data, reports_dir / "report.csv")
        export_markdown(data, reports_dir / "report.md")
        export_html(dashboard, reports_dir / "report.html")
        export_xml(data, reports_dir / "report.xml")
        # PDF is best-effort: skipped cleanly if the optional 'pdf' extra (reportlab)
        # isn't installed, so the framework never hard-depends on it.
        export_pdf(data, dashboard["boot"], reports_dir / "report.pdf")
        export_json({"plugin_runs": data["plugin_runs"]}, reports_dir / "performance.json")
        # Versioned, scope-enforced machine-readable handoff for a separate testing
        # framework (docs/RECON_EXPORT.md). Recon data only — no attack logic.
        write_recon_export(
            self._workspace.next_stage_path("recon_export.json"),
            build_recon_export(data, self._repos.scan.get_scope(self._scan_id), package_version()),
        )
        # LLM-optimized handoff artifacts (llm_context.md + llm_js_bundle_*.js) into
        # next-stage/ — derived from the same collected data, so they never drift.
        LlmExporter(self._workspace, data, dashboard).export()

    def _collect(self) -> dict[str, Any]:
        subdomains = self._repos.subdomains.list_all()
        hosts = self._repos.hosts.list_all()
        ips = self._repos.ips.list_all()
        cloud_assets = self._repos.cloud_assets.list_all()
        ports = self._repos.ports.list_all()
        services = self._repos.services.list_all()
        technologies = self._repos.technologies.list_all()
        waf_results = self._repos.waf.list_all()
        cms_detections = self._repos.cms.list_all()
        urls = self._repos.urls.list_all()
        directories = self._repos.directories.list_all()
        js_urls = sorted(u.raw_url for u in urls if u.path.lower().endswith((".js", ".mjs")))
        js_endpoints = self._repos.js_endpoints.list_all()
        api_endpoints = self._repos.api_endpoints.list_all()
        # Findings are validated centrally here so the stats count, risk score, and every
        # report format see the same confirmed set. Unconfirmed candidates (401/403, soft
        # 404s, unprobed filename/keyword matches) are kept separately as unscored inventory.
        urls_dump = [u.model_dump(mode="json") for u in urls]
        confirmed, finding_candidates = partition_findings(
            [f.model_dump(mode="json") for f in self._repos.findings.list_all()], urls_dump
        )
        # Confirmed but informational (a normal robots.txt / security.txt, a login page) is
        # inventory, not a security-relevant finding: reported as an observation, never
        # counted as a finding.
        findings = [f for f in confirmed if finding_severity(f) is not Severity.INFO]
        observations = [f for f in confirmed if finding_severity(f) is Severity.INFO]
        secrets = self._repos.secrets.list_all()
        osint = self._repos.osint.list_all()
        screenshots = self._repos.screenshots.list_all()
        whois_records = self._repos.whois.list_all()
        scope = self._repos.scan.get_scope(self._scan_id)

        dns_by_subdomain: dict[str, list[dict[str, Any]]] = {}
        for subdomain in subdomains:
            subdomain_id = self._repos.subdomains.get_id_by_name(subdomain.name)
            if subdomain_id is None:
                continue
            records = self._repos.dns.list_for_subdomain(subdomain_id)
            if records:
                dns_by_subdomain[subdomain.name] = [
                    r.model_dump(mode="json", exclude={"subdomain_name"}) for r in records
                ]

        classified_urls: dict[str, list[str]] = {}
        for url in urls:
            for category in url.categories:
                classified_urls.setdefault(category.value, []).append(url.normalized_url)
        for category_name in classified_urls:
            classified_urls[category_name].sort()

        screenshots_view = [
            {
                "host_url": shot.host_url,
                "file_path": shot.file_path,
                "status": shot.status,
                "report_relative_path": f"../{shot.file_path}",
                "ocr": shot.ocr,
            }
            for shot in screenshots
        ]

        plugin_runs = self._repos.plugin_runs.list_all()
        live_hosts = [h for h in hosts if h.is_live]
        tool_outputs = self._collect_tool_outputs(plugin_runs)

        return {
            "scan": self._repos.scan.get_summary(self._scan_id),
            "scope_root_domains": sorted(scope.root_domains) if scope else [],
            "stats": {
                "subdomains": len(subdomains),
                "hosts_probed": len(hosts),
                "live_hosts": len(live_hosts),
                "ip_addresses": len(ips),
                "cloud_assets": len(cloud_assets),
                "dns_records": sum(len(v) for v in dns_by_subdomain.values()),
                "open_ports": len(ports),
                "services": len(services),
                "technologies": len(technologies),
                "cms": len(cms_detections),
                "urls": len(urls),
                "directories": len(directories),
                "javascript_files": len(js_urls),
                "javascript_endpoints": len(js_endpoints),
                "interesting_findings": len(findings),  # post false-positive filtering
                "detected_secrets": len(secrets),
                "osint_entries": len(osint),
                "screenshots": len(screenshots),
                "plugin_runs": len(plugin_runs),
            },
            "subdomains": [s.model_dump(mode="json") for s in subdomains],
            "hosts": [h.model_dump(mode="json") for h in hosts],
            "ips": [ip.model_dump(mode="json") for ip in ips],
            "cloud_assets": [a.model_dump(mode="json") for a in cloud_assets],
            "dns_records": dns_by_subdomain,
            "ports": [p.model_dump(mode="json") for p in ports],
            "services": [s.model_dump(mode="json") for s in services],
            "technologies": [t.model_dump(mode="json") for t in technologies],
            "waf": [w.model_dump(mode="json") for w in waf_results],
            "cms": [c.model_dump(mode="json") for c in cms_detections],
            "urls": urls_dump,
            "classified_urls": classified_urls,
            "directories": [
                {
                    "url": d.url,
                    "status_code": d.status_code,
                    "content_length": d.content_length,
                    "source_plugin": d.source_plugin,
                }
                for d in directories
            ],
            "javascript_files": js_urls,
            "javascript_endpoints": [e.model_dump(mode="json") for e in js_endpoints],
            "api_endpoints_discovered": [a.model_dump(mode="json") for a in api_endpoints],
            "findings": findings,
            "observations": observations,
            "finding_candidates": finding_candidates,
            "secrets": [s.model_dump(mode="json") for s in secrets],
            "osint": [o.model_dump(mode="json") for o in osint],
            "screenshots": screenshots_view,
            "whois": [w.model_dump(mode="json") for w in whois_records],
            "plugin_runs": plugin_runs,
            "tool_outputs": tool_outputs,
        }

    # ------------------------------------------------------------------ tool log index
    # Plugins stream subprocess stdout/stderr into ``<workspace>/raw/<plugin>.log`` (fan-out
    # plugins write per-host sub-logs ``<plugin>-<slug>.log``). The dashboard surfaces these
    # verbatim so a hunter can see what each tool actually produced. The log files can be
    # huge (feroxbuster logs reach 10s of MB), so we embed only the head + tail into the
    # report shard and link to the full file on disk.

    _HEAD_LINES = 400
    _TAIL_LINES = 400
    _MAX_EMBED_BYTES = 2 * 1024 * 1024  # 2 MB hard cap per tool, trimmed from the middle

    def _collect_tool_outputs(self, plugin_runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
        raw_dir = self._workspace.raw_dir
        if not raw_dir.is_dir():
            return []
        # Build a quick index of plugin-run status/duration, keyed by plugin_name, so each
        # card can carry a status pill without the client reloading another shard.
        run_index: dict[str, dict[str, Any]] = {}
        for run in plugin_runs:
            run_index[str(run.get("plugin_name") or "")] = run

        entries: dict[str, dict[str, Any]] = {}
        for log_path in sorted(raw_dir.glob("*.log")):
            stem = log_path.stem
            plugin, child = _split_plugin_log_name(stem)
            group = entries.setdefault(
                plugin,
                {
                    "plugin": plugin,
                    "primary_log": None,
                    "children": [],
                    "total_size_bytes": 0,
                    "total_line_count": 0,
                    "run": run_index.get(plugin),
                },
            )
            card = _build_log_card(
                log_path, self._HEAD_LINES, self._TAIL_LINES, self._MAX_EMBED_BYTES
            )
            if child is None:
                group["primary_log"] = card
            else:
                card["host"] = child
                group["children"].append(card)
            group["total_size_bytes"] += int(card["size_bytes"])
            group["total_line_count"] += int(card["line_count"])

        for group in entries.values():
            group["children"].sort(key=lambda c: str(c.get("host") or c.get("name") or ""))
        # Order: plugins with any failure first (so the user sees failures at a glance),
        # then alphabetical. Status comes from plugin_run when available.
        def _sort_key(group: dict[str, Any]) -> tuple[int, str]:
            run = group.get("run") or {}
            status = str(run.get("status") or "").lower()
            weight = 0 if status in {"failed", "timed_out"} else 1
            return (weight, group["plugin"])

        return sorted(entries.values(), key=_sort_key)


# ------------------------------------------------------------------ module helpers


_FANOUT_SPLIT_RE = re.compile(
    r"^(?P<plugin>[a-zA-Z0-9]+(?:-[a-zA-Z0-9]+)*?)-"
    r"(?P<child>https?_.+|\d+\.\d+\.\d+\.\d+.*)$"
)
# Known fan-out prefixes whose child suffix is a host/IP; anything else we treat as a
# plugin name unto itself (e.g. "cloud-buckets.log" is one tool, not cloud/buckets).
_FANOUT_PLUGINS = (
    "feroxbuster", "nmap", "gowitness", "katana", "ip-enrichment",
    # wafw00f writes one sub-log per host, dig one per DNS record type (dig-mx/-ns/-txt).
    # Listing them here nests those sub-logs under the parent tool's card instead of
    # showing each as a standalone card with no run status ("unknown").
    "wafw00f", "dig",
)


def _split_plugin_log_name(stem: str) -> tuple[str, str | None]:
    """Return (plugin_name, child_or_None) for a ``raw/<stem>.log`` file.

    Fan-out plugins produce ``<plugin>-<host-or-ip>.log`` sub-logs alongside their primary
    combined log. Everything else is a single log file per plugin, including hyphenated
    plugin names like ``cloud-buckets`` or ``cms-detection``.
    """
    for prefix in _FANOUT_PLUGINS:
        if stem == prefix:
            return prefix, None
        if stem.startswith(prefix + "-"):
            return prefix, stem[len(prefix) + 1 :]
    return stem, None


def _build_log_card(
    log_path: Path, head_lines: int, tail_lines: int, max_embed_bytes: int
) -> dict[str, Any]:
    """Read a raw-log file into a JSON-safe card with head+tail excerpts.

    Reads the file once, line-by-line, so an 80 MB feroxbuster log never lives in memory
    as a single string — we keep two bounded deques (head and tail) and sum size/lines.
    """
    stat = log_path.stat()
    size_bytes = stat.st_size
    head: list[str] = []
    tail: list[str] = []
    line_count = 0
    truncated = False
    try:
        with log_path.open("r", encoding="utf-8", errors="replace") as fh:
            for raw_line in fh:
                line_count += 1
                line = raw_line.rstrip("\n")
                if len(head) < head_lines:
                    head.append(line)
                    continue
                tail.append(line)
                if len(tail) > tail_lines:
                    tail.pop(0)
                    truncated = True
    except OSError:
        pass

    head_text = "\n".join(head)
    tail_text = "\n".join(tail)
    # Second-tier cap: even head+tail can be large if a tool wrote 400 extremely long
    # lines (feroxbuster banner + JSON bodies). Trim to max_embed_bytes total.
    if len(head_text) + len(tail_text) > max_embed_bytes:
        budget = max_embed_bytes // 2
        head_text = head_text[:budget]
        tail_text = tail_text[-budget:] if tail_text else ""
        truncated = True

    # The report lives at <workspace>/reports/report.html; raw logs are at
    # <workspace>/raw/<name>.log, so a relative "../raw/<name>.log" link works whether the
    # report is opened from disk or served statically.
    rel_path = f"../raw/{log_path.name}"

    # Heuristic format sniff so the viewer can pretty-print JSONL (naabu, httpx) while
    # leaving plain-text tools (nmap, amass) alone. Cheap: look at the first non-blank line.
    fmt = "text"
    first_nonblank = next((line for line in head if line.strip()), "")
    first_char = first_nonblank.lstrip()[:1]
    if first_char in {"{", "["}:
        fmt = "jsonl"
    elif first_nonblank.startswith("<"):
        fmt = "xml"

    return {
        "name": log_path.name,
        "size_bytes": size_bytes,
        "line_count": line_count,
        "truncated": truncated,
        "head": head_text,
        "tail": tail_text if tail_text else None,
        "report_relative_path": rel_path,
        "format": fmt,
    }
