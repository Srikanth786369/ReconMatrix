"""Phase D reporting extensions: scores, summaries/distributions, and XML/PDF export."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from reconmatrix.reporting import aggregations as agg
from reconmatrix.reporting.exporters.pdf_exporter import export_pdf
from reconmatrix.reporting.exporters.xml_exporter import _clean_text, export_xml


def test_attack_surface_score_scales_and_labels() -> None:
    empty = agg.attack_surface_score(
        live_hosts=0, open_ports=0, urls=0, findings=0, secrets=0, takeover=0
    )
    assert empty["score"] == 0 and empty["label"] == "Minimal"

    big = agg.attack_surface_score(
        live_hosts=80, open_ports=60, urls=20000, findings=60, secrets=10, takeover=5
    )
    assert big["score"] == 100 and big["label"] == "Extensive"
    assert any(f["name"] == "Secrets/exposures" for f in big["factors"])


def test_recon_score_measures_coverage() -> None:
    none = agg.recon_score({"subdomains": 0, "live_hosts": 0, "urls": 0})
    assert none["score"] == 0 and none["grade"] == "F"

    full = agg.recon_score({"subdomains": 5, "live_hosts": 3, "urls": 100})
    assert full["score"] == 100 and full["grade"] == "A"

    partial = agg.recon_score({"a": 1, "b": 0, "c": 0, "d": 0})
    assert partial["score"] == 25


def test_secrets_summary_filters_and_counts() -> None:
    findings = [
        {"finding_type": "git_exposure", "evidence": "https://x/.git/", "note": None},
        {"finding_type": "env_exposure", "evidence": "https://x/.env", "note": None},
        {"finding_type": "admin_panel", "evidence": "https://x/admin", "note": None},
    ]
    summary = agg.secrets_summary(findings)
    assert summary["total"] == 2  # admin_panel is not a secret/exposure
    labels = {row["label"] for row in summary["by_type"]}
    assert labels == {"git_exposure", "env_exposure"}


def test_cookie_summary_flags() -> None:
    hosts = [
        {"headers": {"Set-Cookie": "sessionid=abc; HttpOnly; Secure; SameSite=Lax"}},
        {"headers": {"Set-Cookie": "tracker=1"}},
        {"headers": {"Server": "nginx"}},  # no cookie
    ]
    summary = agg.cookie_summary(hosts)
    assert summary["hosts_with_cookies"] == 2
    assert summary["secure"] == 1
    assert summary["http_only"] == 1
    assert summary["same_site"] == 1


def test_javascript_statistics() -> None:
    js_files = ["https://x/a.js", "https://x/b.js"]
    endpoints = [
        {"category": "fetch_call"},
        {"category": "jwt"},
        {"category": "aws_url"},
    ]
    stats = agg.javascript_statistics(js_files, endpoints)
    assert stats["files"] == 2
    assert stats["endpoints"] == 3
    assert stats["secrets"] == 2  # jwt + aws_url


def test_api_endpoint_summary() -> None:
    classified = {"api": ["u1", "u2"], "graphql": ["g1"], "swagger": [], "rest": ["r1"]}
    summary = agg.api_endpoint_summary(classified)
    assert summary["api"] == 2 and summary["graphql"] == 1 and summary["rest"] == 1
    assert summary["total"] == 4


def test_wordpress_summary() -> None:
    cms = [
        {"cms_name": "WordPress", "version": "6.4",
         "details": {"theme": "twentytwentyfour", "plugins": ["woocommerce"], "rest_api": True}},
        {"cms_name": "WordPress", "version": "6.3",
         "details": {"theme": "twentytwentyfour", "plugins": ["yoast"], "xmlrpc": True}},
        {"cms_name": "Drupal", "version": "10", "details": {}},
    ]
    summary = agg.wordpress_summary(cms)
    assert summary["hosts"] == 2
    assert summary["versions"] == ["6.3", "6.4"]
    assert summary["rest_api_exposed"] == 1
    assert summary["xmlrpc_enabled"] == 1
    assert summary["top_themes"][0] == {"label": "twentytwentyfour", "count": 2}


def test_discovery_timeline_is_cumulative() -> None:
    runs = [
        {"plugin_name": "subfinder", "stage": "subdomain_enum",
         "finished_at": "2026-01-01T00:00:10", "output_lines": 100},
        {"plugin_name": "dnsx", "stage": "dns_resolution",
         "finished_at": "2026-01-01T00:00:20", "output_lines": 50},
        {"plugin_name": "pending", "stage": "x", "finished_at": None, "output_lines": 5},
    ]
    timeline = agg.discovery_timeline(runs)
    assert len(timeline) == 2  # the unfinished run is excluded
    assert timeline[0]["cumulative"] == 100
    assert timeline[1]["cumulative"] == 150


def test_service_distribution() -> None:
    services = [{"service_name": "http"}, {"service_name": "http"}, {"service_name": "ssh"}]
    dist = agg.service_distribution(services)
    assert dist[0] == {"label": "http", "count": 2}


def test_xml_export_is_wellformed_and_contains_data(tmp_path: Path) -> None:
    data = {
        "scan": {"target": "example.com", "status": "completed"},
        "subdomains": [{"name": "a.example.com"}, {"name": "b.example.com"}],
        "stats": {"subdomains": 2},
    }
    out = tmp_path / "report.xml"
    export_xml(data, out)
    root = ET.parse(out).getroot()  # raises if malformed
    assert root.tag == "report"
    assert root.findtext("scan/target") == "example.com"
    assert len(root.findall("subdomains/item")) == 2


def test_xml_export_strips_invalid_chars(tmp_path: Path) -> None:
    # a NUL byte in a title must not produce an invalid XML document
    data = {"hosts": [{"title": "bad\x00title"}]}
    out = tmp_path / "r.xml"
    export_xml(data, out)
    root = ET.parse(out).getroot()
    assert root.findtext("hosts/item/title") == "badtitle"
    assert _clean_text("ok\x00\x01text") == "oktext"


def test_pdf_export_writes_a_pdf(tmp_path: Path) -> None:
    boot = {
        "meta": {"scan": {"target": "example.com", "status": "completed"}},
        "stats": {"subdomains": 3, "live_hosts": 2, "urls": 100, "secrets": 1},
        "aggregates": {
            "attack_surface_score": {"score": 42, "label": "Moderate"},
            "recon_score": {"score": 80, "grade": "B"},
            "top_technologies": [{"label": "nginx", "count": 2}],
            "finding_types": [{"label": "git_exposure", "count": 1}],
        },
    }
    out = tmp_path / "report.pdf"
    wrote = export_pdf({}, boot, out)
    # reportlab is installed in dev/test env, so a real PDF is produced
    assert wrote is True
    assert out.exists() and out.stat().st_size > 0
    assert out.read_bytes().startswith(b"%PDF")
