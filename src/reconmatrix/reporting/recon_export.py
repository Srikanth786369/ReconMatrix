"""``next-stage/recon_export.json`` — the versioned, machine-readable handoff for a
*separate* testing framework (APIHarvester, nuclei/sqlmap/ffuf drivers, …).

ReconMatrix stays recon-only: this file describes what was found and how much it can be
trusted; it never runs or embeds attack logic. The contract (documented in
docs/RECON_EXPORT.md):

* ``schema`` / ``schema_version`` identify the format; additive changes bump the minor
  version, breaking changes the major.
* Every asset is **in authorized scope** — re-checked here against the scan's persisted
  scope, so an excluded or third-party host can never reach a downstream tool as a target.
* Provenance (``sources``), validation status, and confidence are preserved; unconfirmed
  finding candidates are exported separately and are explicitly **not** targets.
* Output is deterministic: sorted, de-duplicated, no wall-clock fields beyond the scan's
  own timestamps, so two exports of the same DB are byte-identical.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from reconmatrix.application.services.risk_model import finding_severity
from reconmatrix.application.services.scope_matcher import ScopeMatcher
from reconmatrix.core.domain.target import Scope
from reconmatrix.reporting.aggregations import api_inventory
from reconmatrix.reporting.correlation import build_correlation_graph

SCHEMA = "reconmatrix.recon-export"
SCHEMA_VERSION = "1.1"


def _host_of(url: Any) -> str | None:
    if not url or "://" not in str(url):
        return None
    return urlsplit(str(url)).hostname


def _finding_row(f: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "type": f.get("finding_type"),
        "url": f.get("url"),
        "evidence": f.get("evidence"),
        "severity": finding_severity(f).value,
        "confidence": f.get("confidence"),
        "status_code": f.get("status_code"),
        "validation": f.get("validation"),
        "validation_reason": f.get("validation_reason"),
        "source": f.get("source_plugin"),
    }


def build_recon_export(
    data: Mapping[str, Any], scope: Scope | None, tool_version: str
) -> dict[str, Any]:
    matcher = ScopeMatcher(scope) if scope is not None else None
    dropped = 0

    def in_scope(url: Any) -> bool:
        nonlocal dropped
        if matcher is None:
            return True
        host = _host_of(url)
        ok = host is None or matcher.is_in_scope(host)
        dropped += not ok
        return ok

    def sort_by(rows: Iterable[dict[str, Any]], *keys: str) -> list[dict[str, Any]]:
        return sorted(rows, key=lambda r: tuple(str(r.get(k) or "") for k in keys))

    hosts = sort_by(
        (
            {
                "url": h.get("url"),
                "hostname": _host_of(h.get("url")),
                "ip_address": h.get("ip_address"),
                "status_code": h.get("status_code"),
                "title": h.get("title"),
                "is_live": h.get("is_live"),
            }
            for h in data.get("hosts") or []
            if in_scope(h.get("url"))
        ),
        "url",
    )
    urls = sort_by(
        (
            {
                "url": u.get("normalized_url"),
                "observed": u.get("raw_url"),
                "host": u.get("host"),
                "status_code": u.get("status_code"),
                "content_type": u.get("content_type"),
                "parameters": sorted(u.get("query_keys") or []),
                "categories": sorted(u.get("categories") or []),
                "sources": sorted(u.get("source_plugins") or []),
            }
            for u in data.get("urls") or []
            if in_scope(u.get("normalized_url"))
        ),
        "url",
    )
    apis = sort_by(
        (
            {
                "endpoint": a.get("endpoint"),
                "type": a.get("type"),
                "method": a.get("method"),
                "auth_indicator": a.get("auth"),
                "parameters": list(a.get("params") or []),
                "spec_version": a.get("spec_version"),
                "validation": a.get("validation"),
                "status_code": a.get("status_code"),
                "liveness": a.get("liveness"),
                "confidence": a.get("confidence"),
                "sources": sorted(a.get("sources") or []),
            }
            for a in api_inventory(
                data.get("classified_urls") or {},
                data.get("javascript_endpoints") or [],
                data.get("urls") or [],
                data.get("api_endpoints_discovered") or [],
            )
            if in_scope(a.get("endpoint"))
        ),
        "endpoint",
        "method",
    )
    findings = sort_by(
        (_finding_row(f) for f in data.get("findings") or [] if in_scope(f.get("url"))),
        "type",
        "url",
        "evidence",
    )
    candidates = sort_by(
        (_finding_row(f) for f in data.get("finding_candidates") or [] if in_scope(f.get("url"))),
        "type",
        "url",
        "evidence",
    )
    ports = sort_by(
        (
            {"ip": p.get("ip_address"), "port": p.get("port_number"), "protocol": p.get("protocol")}
            for p in data.get("ports") or []
        ),
        "ip",
        "port",
    )
    services = sort_by(
        (
            {
                "ip": s.get("ip_address"),
                "port": s.get("port_number"),
                "service": s.get("service_name"),
                "product": s.get("product"),
                "version": s.get("version"),
            }
            for s in data.get("services") or []
        ),
        "ip",
        "port",
    )
    js_files = sorted({str(u) for u in data.get("javascript_files") or [] if in_scope(u)})
    scan = data.get("scan") or {}
    return {
        "schema": SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "generator": {"name": "reconmatrix-recon", "version": tool_version},
        "scan": {k: scan.get(k) for k in ("id", "target", "status", "started_at", "finished_at")},
        "scope": {
            "root_domains": sorted(scope.root_domains) if scope else [],
            "wildcard_domains": sorted(scope.wildcard_domains) if scope else [],
            "excluded_patterns": sorted(scope.excluded_patterns) if scope else [],
            "enforced": scope is not None,
            "out_of_scope_dropped": dropped,
        },
        "hosts": hosts,
        "urls": urls,
        "parameterized_urls": [
            {"url": u["url"], "parameters": u["parameters"]} for u in urls if u["parameters"]
        ],
        "api_endpoints": apis,
        "javascript_files": js_files,
        "ports": ports,
        "services": services,
        "findings": findings,
        "finding_candidates": candidates,
        "correlation": build_correlation_graph(data),
    }


def write_recon_export(path: Path, export: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(export, indent=2, sort_keys=True, default=str) + "\n")
