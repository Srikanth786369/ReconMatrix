"""Transforms the flat collected scan data into the dashboard payload the HTML report
consumes.

The payload is split into two tiers so the report scales to huge scans while staying far
under the 20MB budget:

* **boot** — small: scan meta, headline stats, and every precomputed aggregate/chart
  series. Inlined into ``report.html`` so the dashboard paints instantly.
* **sections** — heavy: the per-record tables (URLs, hosts, findings, …). Each is written
  to its own ``data/<key>.js`` shard by the HTML exporter and loaded on demand when the
  user navigates to it, so ``report.html`` never carries thousands of rows.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from reconmatrix.application.services import attribution
from reconmatrix.application.services.risk_model import finding_severity
from reconmatrix.reporting import aggregations as agg
from reconmatrix.reporting.correlation import build_correlation_graph

# Section keys whose data is heavy and must be lazy-loaded as a separate shard rather than
# inlined in report.html. Order defines a stable, human-readable manifest.
SECTION_KEYS: tuple[str, ...] = (
    "subdomains",
    "dns",
    "ips",
    "hosts",
    "ports",
    "services",
    "technologies",
    "waf",
    "cms",
    "directories",
    "urls",
    "javascript_files",
    "javascript_endpoints",
    "api_inventory",
    "correlation",
    "findings",
    "observations",
    "finding_candidates",
    "screenshots",
    "whois",
    "osint",
    "security_headers",
    "classified_urls",
    "plugin_runs",
    "tool_outputs",
)


def _duration_seconds(started: str | None, finished: str | None) -> float | None:
    if not started or not finished:
        return None
    try:
        return (datetime.fromisoformat(finished) - datetime.fromisoformat(started)).total_seconds()
    except ValueError:
        return None


def _flatten_dns(dns_by_subdomain: dict[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for subdomain, records in dns_by_subdomain.items():
        for record in records:
            rows.append(
                {
                    "subdomain": subdomain,
                    "record_type": record.get("record_type"),
                    "value": record.get("value"),
                    "ttl": record.get("ttl"),
                }
            )
    rows.sort(key=lambda r: (str(r["subdomain"]), str(r["record_type"])))
    return rows


def build_dashboard(data: dict[str, Any]) -> dict[str, Any]:
    """Build the two-tier dashboard payload from the collected ``data`` dict."""
    scan = data.get("scan") or {}
    hosts: list[dict[str, Any]] = data.get("hosts") or []
    live_hosts = [h for h in hosts if h.get("is_live", True)]
    ips: list[dict[str, Any]] = data.get("ips") or []
    urls: list[dict[str, Any]] = data.get("urls") or []
    ports: list[dict[str, Any]] = data.get("ports") or []
    findings: list[dict[str, Any]] = data.get("findings") or []
    plugin_runs: list[dict[str, Any]] = data.get("plugin_runs") or []
    tool_outputs: list[dict[str, Any]] = data.get("tool_outputs") or []
    dns_by_subdomain: dict[str, list[dict[str, Any]]] = data.get("dns_records") or {}
    classified_urls: dict[str, list[str]] = data.get("classified_urls") or {}

    # --- Technologies: engine-detected + header-inferred, merged with confidence --------
    engine_tech: list[dict[str, Any]] = data.get("technologies") or []
    inferred_tech = agg.infer_technologies_from_hosts(hosts)
    merged_tech = agg.merge_technologies([*engine_tech, *inferred_tech])

    # --- URLs: enrich with host-level metadata (alive/server/title/tech) already gathered
    enriched_urls = agg.enrich_urls_with_host_metadata(
        urls, hosts, [*engine_tech, *inferred_tech]
    )

    # --- Security / email / cloud / takeover posture ------------------------------------
    cloud_assets: list[dict[str, Any]] = data.get("cloud_assets") or []
    security = agg.security_header_report(hosts)
    email = agg.email_security_report(dns_by_subdomain)
    # Attribution tokens from the authorized scope: generic bucket-name permutations that
    # collide with strangers' buckets are split out of the target's cloud inventory.
    cloud_org_tokens = attribution.org_tokens(data.get("scope_root_domains") or [])
    cloud = agg.cloud_asset_report(ips, findings, cloud_assets, org_tokens=cloud_org_tokens)
    takeover = agg.takeover_candidates(dns_by_subdomain)
    cms_detections: list[dict[str, Any]] = data.get("cms") or []
    cms = agg.cms_summary(cms_detections)
    dns_flat = _flatten_dns(dns_by_subdomain)

    # --- Scores, summaries & distributions (Phase D reporting extensions) --------------
    services: list[dict[str, Any]] = data.get("services") or []
    js_files: list[Any] = data.get("javascript_files") or []
    js_endpoints: list[dict[str, Any]] = data.get("javascript_endpoints") or []
    subdomains: list[dict[str, Any]] = data.get("subdomains") or []

    secret_rows: list[dict[str, Any]] = data.get("secrets") or []
    secrets = agg.secrets_summary(findings, secret_rows)
    cookies = agg.cookie_summary(hosts)
    javascript = agg.javascript_statistics(js_files, js_endpoints)
    api_endpoints = agg.api_endpoint_summary(classified_urls)
    # Build the URL probe index once and share it across the report consumers (API
    # inventory + JS file inventory) instead of each rebuilding it over every URL.
    probe_index = agg.build_probe_index(enriched_urls)
    api_inventory = agg.api_inventory(
        classified_urls,
        js_endpoints,
        enriched_urls,
        data.get("api_endpoints_discovered") or [],
        probe_index=probe_index,
    )
    wordpress = agg.wordpress_summary(cms_detections)
    discovery = agg.discovery_timeline(plugin_runs)
    osint_entries: list[dict[str, Any]] = data.get("osint") or []
    osint = agg.osint_summary(osint_entries)
    attack_surface = agg.attack_surface_score(
        live_hosts=len(live_hosts),
        open_ports=len(ports),
        urls=len(urls),
        findings=len(findings),
        secrets=secrets["total"],
        takeover=len(takeover),
    )
    recon = agg.recon_score(
        {
            "subdomains": len(subdomains),
            "dns_records": sum(len(v) for v in dns_by_subdomain.values()),
            "live_hosts": len(live_hosts),
            "open_ports": len(ports),
            "technologies": len(merged_tech),
            "urls": len(urls),
            "javascript_endpoints": len(js_endpoints),
            "screenshots": len(data.get("screenshots") or []),
            "cms": len(cms_detections),
            "whois": len(data.get("whois") or []),
        }
    )

    # --- Risk model: the risk-first rollup + recommendations engine ---------------------
    security_summary = {
        "missing": security["missing_summary"],
        "hosts_analyzed": security["hosts_analyzed"],
    }
    # Enrich each finding with its shared-model severity so the Findings table and facet
    # read the same band as the risk rollup (single source of truth — never re-derived).
    findings_ranked = [
        {**f, "severity": finding_severity(f).value}
        for f in findings
    ]
    risk = agg.risk_summary(findings, secret_rows, takeover, top=200)
    recommendations = agg.recommendations(
        findings, secret_rows, takeover, classified_urls, cloud, security_summary
    )
    risk_dimensions = agg.risk_dimensions(
        findings, secret_rows, takeover, cloud, security_summary, classified_urls, merged_tech
    )

    # --- Aggregates / chart series ------------------------------------------------------
    aggregates = {
        "top_technologies": [
            {"label": t["name"], "count": t["host_count"] or 1} for t in merged_tech[:10]
        ],
        "top_ports": agg.top_counts(ports, "port_number", limit=10),
        "status_histogram": agg.status_histogram(live_hosts),
        "url_status_histogram": agg.status_histogram(urls),
        "top_content_types": agg.top_counts(urls, "content_type", limit=10),
        "top_extensions": agg.extension_histogram(urls, limit=12),
        "response_time_distribution": agg.response_time_distribution(urls),
        "top_servers": agg.top_servers(urls, limit=10),
        "redirect_stats": agg.redirect_stats(urls),
        "url_categories": [
            {"label": category, "count": len(items)}
            for category, items in sorted(
                classified_urls.items(), key=lambda kv: -len(kv[1])
            )
        ],
        "finding_types": agg.top_counts(findings, "finding_type", limit=15),
        "dns_types": agg.dns_type_histogram(dns_by_subdomain),
        "asn_breakdown": agg.top_counts(ips, "asn_org", limit=10),
        "timeline": agg.plugin_timeline(plugin_runs),
        "security_summary": security_summary,
        "risk": risk,
        "risk_dimensions": risk_dimensions,
        "recommendations": recommendations,
        "email_security": email,
        "cloud": cloud,
        "takeover": takeover,
        "cms": cms,
        "attack_surface_score": attack_surface,
        "recon_score": recon,
        "secrets": secrets,
        "cookies": cookies,
        "javascript": javascript,
        "api_endpoints": api_endpoints,
        "wordpress": wordpress,
        "service_distribution": agg.service_distribution(services),
        "discovery_timeline": discovery,
        "osint": osint,
        # Compact sidebar manifest: one row per tool whose raw log is embedded. Carries
        # just enough (name, status, size, line count) for the nav to paint tool cards
        # without loading the ``tool_outputs`` shard.
        "tool_output_index": [
            {
                "plugin": g["plugin"],
                "status": ((g.get("run") or {}).get("status") or "unknown"),
                "duration_seconds": (g.get("run") or {}).get("duration_seconds"),
                "line_count": g["total_line_count"],
                "size_bytes": g["total_size_bytes"],
                "has_children": bool(g["children"]),
                "child_count": len(g["children"]),
            }
            for g in tool_outputs
        ],
    }

    duration = _duration_seconds(scan.get("started_at"), scan.get("finished_at"))

    # --- Headline stats (superset of the legacy stats block) ----------------------------
    base_stats = dict(data.get("stats") or {})
    base_stats.update(
        {
            "technologies": len(merged_tech),
            # Total cloud footprint: cloud-hosted IPs + discovered storage buckets.
            "cloud_assets": sum(int(row["assets"]) for row in cloud["provider_inventory"]),
            "takeover_candidates": len(takeover),
            "api_endpoints": len(api_inventory),
            "url_categories": len(classified_urls),
            "attack_surface_score": attack_surface["score"],
            "recon_score": recon["score"],
            "secrets": secrets["total"],
            "osint_entries": osint["total"],
            "risk_score": risk["score"],
            "risk_posture": risk["posture"],
            "exposure_score": risk_dimensions["exposure_score"],
            "risk_actionable": risk["actionable"],
            "risk_critical": risk["counts"]["critical"],
            "risk_high": risk["counts"]["high"],
            "risk_medium": risk["counts"]["medium"],
            "risk_low": risk["counts"]["low"],
            "risk_info": risk["counts"]["info"],
        }
    )

    # --- Heavy per-section tables (each becomes a lazy-loaded shard) ---------------------
    sections: dict[str, Any] = {
        "subdomains": data.get("subdomains") or [],
        "dns": dns_flat,
        "ips": ips,
        "hosts": live_hosts,
        "ports": ports,
        "services": data.get("services") or [],
        "technologies": merged_tech,
        "waf": data.get("waf") or [],
        "cms": cms_detections,
        "directories": data.get("directories") or [],
        "urls": enriched_urls,
        "javascript_files": agg.javascript_file_inventory(
            enriched_urls, js_endpoints, probe_index=probe_index
        ),
        "javascript_endpoints": data.get("javascript_endpoints") or [],
        "api_inventory": api_inventory,
        "correlation": build_correlation_graph(data),
        "findings": findings_ranked,
        "observations": [
            {**f, "severity": finding_severity(f).value} for f in data.get("observations") or []
        ],
        "finding_candidates": [
            {**f, "severity": finding_severity(f).value}
            for f in data.get("finding_candidates") or []
        ],
        "screenshots": data.get("screenshots") or [],
        "whois": data.get("whois") or [],
        "osint": osint_entries,
        "security_headers": security["rows"],
        "classified_urls": classified_urls,
        "plugin_runs": plugin_runs,
        "tool_outputs": tool_outputs,
    }

    # Manifest: what each section holds and how many rows, so the shell can show counts and
    # decide what to lazy-load without ever touching the heavy shard.
    manifest = {key: {"count": _section_count(sections.get(key))} for key in SECTION_KEYS}

    boot = {
        "meta": {
            "generator": "ReconMatrix Recon",
            "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "scan": {
                "id": scan.get("id"),
                "target": scan.get("target"),
                "status": scan.get("status"),
                "started_at": scan.get("started_at"),
                "finished_at": scan.get("finished_at"),
                "duration_seconds": duration,
            },
        },
        "stats": base_stats,
        "aggregates": aggregates,
        "manifest": manifest,
        # Scan-over-scan diff payload (None on a target's first scan); the reporting layer
        # attaches it to ``data`` before build_dashboard so report.json/html carry it.
        "historical": data.get("historical"),
    }
    return {"boot": boot, "sections": sections}


def _section_count(value: Any) -> int:
    if isinstance(value, dict):
        return sum(len(v) for v in value.values() if isinstance(v, list))
    if isinstance(value, list):
        return len(value)
    return 0
