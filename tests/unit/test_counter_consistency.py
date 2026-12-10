"""Objective 10 — single source of truth. Every sidebar count (the section manifest the
nav reads) and every headline stat (the dashboard cards) for the same concept must be
derived from the same normalized payload, so they can never disagree.

This is the drift guard: sections that build_dashboard *derives* (technologies merged by
name, the consolidated API inventory, the OSINT rollup) must have their headline stat
reconciled to the derived table — not left at a raw pre-merge count.
"""

from __future__ import annotations

from typing import Any

from reconmatrix.reporting.dashboard import build_dashboard

# section-manifest key -> the headline stat key the UI shows for that same concept
_COUNTER_PAIRS = {
    "subdomains": "subdomains",
    "urls": "urls",
    "directories": "directories",
    "services": "services",
    "ports": "open_ports",
    "ips": "ip_addresses",
    "javascript_endpoints": "javascript_endpoints",
    "javascript_files": "javascript_files",
    "findings": "interesting_findings",
    "osint": "osint_entries",
    "technologies": "technologies",
    "api_inventory": "api_endpoints",
}


def _sample_data() -> dict[str, Any]:
    urls = [
        {"raw_url": "https://x/app.js", "normalized_url": "https://x/app.js",
         "path": "/app.js", "host": "x", "status_code": 200},
        {"raw_url": "https://x/api/v1/users", "normalized_url": "https://x/api/v1/users",
         "path": "/api/v1/users", "host": "x", "status_code": 200},
        {"raw_url": "https://x/home", "normalized_url": "https://x/home",
         "path": "/home", "host": "x", "status_code": 200},
    ]
    return {
        "scan": {"id": "s1", "target": "example.com", "status": "completed"},
        # what ReportGenerator._collect would emit — raw list lengths (note technologies=3)
        "stats": {
            "subdomains": 2,
            "urls": 3,
            "directories": 1,
            "services": 1,
            "open_ports": 1,
            "ip_addresses": 1,
            "javascript_endpoints": 2,
            "javascript_files": 1,
            "interesting_findings": 2,
            "osint_entries": 2,
            "technologies": 3,  # raw, pre-merge
        },
        "subdomains": [
            {"name": "a.example.com", "source_plugins": ["subfinder"]},
            {"name": "b.example.com", "source_plugins": ["subfinder"]},
        ],
        "ips": [{"address": "1.1.1.1"}],
        "ports": [{"ip_address": "1.1.1.1", "port_number": 443, "protocol": "tcp"}],
        "services": [{"ip_address": "1.1.1.1", "port_number": 443, "service_name": "https"}],
        "directories": [{"url": "https://x/admin", "status_code": 200}],
        "urls": urls,
        # 3 raw technology rows, two are the same product on different hosts → 2 merged
        "technologies": [
            {"name": "React", "category": "js", "source_plugin": "whatweb", "host_url": "https://a"},
            {"name": "React", "category": "js", "source_plugin": "webanalyze", "host_url": "https://b"},
            {"name": "nginx", "category": "server", "source_plugin": "whatweb", "host_url": "https://a"},
        ],
        "javascript_endpoints": [
            {"category": "rest_api", "endpoint": "/api/v2/orders", "source_url": "https://x/app.js"},
            {"category": "internal_endpoint", "endpoint": "/home", "source_url": "https://x/app.js"},
        ],
        "findings": [
            {"finding_type": "env_exposure", "evidence": "https://x/.env",
             "url": "https://x/.env", "source_plugin": "sensitive-files"},
            {"finding_type": "login_page", "evidence": "https://x/login", "source_plugin": "urls"},
        ],
        "osint": [
            {"kind": "email", "value": "a@example.com"},
            {"kind": "github", "value": "acme"},
        ],
        "classified_urls": {"api": ["https://x/api/v1/users"], "login": ["https://x/login"]},
    }


def test_manifest_counts_match_headline_stats() -> None:
    boot = build_dashboard(_sample_data())["boot"]
    manifest, stats = boot["manifest"], boot["stats"]
    for section, stat_key in _COUNTER_PAIRS.items():
        assert manifest[section]["count"] == stats[stat_key], (
            f"counter drift: manifest[{section}]={manifest[section]['count']} "
            f"!= stats[{stat_key}]={stats[stat_key]}"
        )


def test_derived_stats_are_reconciled_not_raw() -> None:
    """The technologies stat follows the merged table (2), not the raw pre-merge count (3);
    the API-endpoint stat is the size of the consolidated inventory."""
    dash = build_dashboard(_sample_data())
    boot, sections = dash["boot"], dash["sections"]
    assert boot["stats"]["technologies"] == 2  # merged, not the raw 3 in data["stats"]
    assert len(sections["technologies"]) == 2
    assert boot["stats"]["api_endpoints"] == len(sections["api_inventory"])
    assert boot["stats"]["api_endpoints"] >= 1  # /api/v1/users + /api/v2/orders consolidated


def test_manifest_count_equals_actual_section_length() -> None:
    """The manifest is the authoritative row count — it must equal the shard it describes.
    For list sections that is ``len``; for dict-aggregate sections (classified_urls,
    correlation) it is the shared ``_section_count`` (sum of the list values)."""
    from reconmatrix.reporting.dashboard import _section_count

    dash = build_dashboard(_sample_data())
    boot, sections = dash["boot"], dash["sections"]
    for section, meta in boot["manifest"].items():
        assert meta["count"] == _section_count(sections[section]), (
            f"{section} manifest/section mismatch"
        )
