"""Unit tests for the report aggregations — the cross-record intelligence that powers the
dashboard's new sections (tech merge/confidence, header inference, security/email posture,
cloud grouping, takeover fingerprints)."""

from __future__ import annotations

from reconmatrix.reporting import aggregations as agg


def test_merge_technologies_combines_sources_and_scores_confidence() -> None:
    rows = [
        {"host_url": "https://a", "name": "nginx", "version": "1.18", "source_plugin": "httpx"},
        {"host_url": "https://b", "name": "nginx", "version": None, "source_plugin": "whatweb"},
        {"host_url": "https://a", "name": "PHP", "version": None, "source_plugin": "header-inference"},  # noqa: E501
    ]
    merged = agg.merge_technologies(rows)
    by_name = {t["name"]: t for t in merged}

    nginx = by_name["nginx"]
    assert nginx["host_count"] == 2
    assert set(nginx["sources"]) == {"httpx", "whatweb"}
    assert nginx["version"] == "1.18"
    # two engine sources + a version + multiple hosts => high confidence
    assert nginx["confidence"] >= 75
    assert nginx["confidence_label"] == "high"

    php = by_name["PHP"]
    # single weak (header-inference) source, no version => not high confidence
    assert php["confidence"] < 75


def test_infer_technologies_from_headers() -> None:
    hosts = [
        {
            "url": "https://x",
            "headers": {
                "Server": "nginx/1.20.1",
                "X-Powered-By": "PHP/8.1",
                "Set-Cookie": "laravel_session=abc; path=/",
                "cf-ray": "abc-LHR",
            },
        }
    ]
    inferred = agg.infer_technologies_from_hosts(hosts)
    names = {(t["name"], t.get("version")) for t in inferred}
    assert ("nginx", "1.20.1") in names
    assert ("PHP", "8.1") in names
    assert any(t["name"] == "Laravel" for t in inferred)
    assert any(t["name"] == "Cloudflare" for t in inferred)
    assert all(t["source_plugin"] == "header-inference" for t in inferred)


def test_security_header_report_flags_missing() -> None:
    hosts = [
        {"url": "https://x", "is_live": True, "headers": {"Strict-Transport-Security": "max-age=1"}},  # noqa: E501
        {"url": "https://y", "is_live": True, "headers": {"Content-Security-Policy": "default-src 'self'"}},  # noqa: E501
    ]
    report = agg.security_header_report(hosts)
    assert report["hosts_analyzed"] == 2
    labels = {row["host_url"]: row for row in report["rows"]}
    assert "HSTS" in labels["https://x"]["present"]
    assert "CSP" in labels["https://x"]["missing"]
    # CSP is missing on host x, present on host y => counted once
    csp = next(s for s in report["missing_summary"] if s["label"] == "CSP")
    assert csp["count"] == 1


def test_email_security_detects_spf_dmarc_mx() -> None:
    dns = {
        "example.com": [
            {"record_type": "TXT", "value": '"v=spf1 include:_spf.google.com ~all"'},
            {"record_type": "MX", "value": "10 aspmx.l.google.com"},
        ],
        "_dmarc.example.com": [
            {"record_type": "TXT", "value": "v=DMARC1; p=reject"},
        ],
    }
    checks = {c["name"]: c for c in agg.email_security_report(dns)["checks"]}
    assert checks["SPF"]["present"]
    assert checks["DMARC"]["present"]
    assert checks["MX"]["present"]
    assert not checks["DKIM"]["present"]


def test_takeover_candidates_match_fingerprints() -> None:
    dns = {
        "shop.example.com": [{"record_type": "CNAME", "value": "example.myshopify.com."}],
        "old.example.com": [{"record_type": "CNAME", "value": "example.github.io"}],
        "safe.example.com": [{"record_type": "A", "value": "1.2.3.4"}],
    }
    candidates = agg.takeover_candidates(dns)
    services = {c["subdomain"]: c["service"] for c in candidates}
    assert services["shop.example.com"] == "Shopify"
    assert services["old.example.com"] == "GitHub Pages"
    assert "safe.example.com" not in services


def test_cloud_asset_report_groups_providers_and_buckets() -> None:
    ips = [
        {"address": "1.1.1.1", "cloud_provider": "aws", "is_cdn": False},
        {"address": "2.2.2.2", "cloud_provider": "aws", "is_cdn": True},
        {"address": "3.3.3.3", "cloud_provider": None, "is_cdn": False},
    ]
    findings = [{"finding_type": "cloud_storage_bucket", "evidence": "s3.amazonaws.com/x", "note": None}]  # noqa: E501
    report = agg.cloud_asset_report(ips, findings)
    assert report["providers"][0]["provider"] == "aws"
    assert report["providers"][0]["count"] == 2
    assert report["cdn_ip_count"] == 1
    assert len(report["storage_buckets"]) == 1


def test_status_histogram_buckets_by_class() -> None:
    rows = [{"status_code": 200}, {"status_code": 204}, {"status_code": 404}, {"status_code": None}]
    hist = {b["label"]: b["count"] for b in agg.status_histogram(rows)}
    assert hist["2xx"] == 2
    assert hist["4xx"] == 1
    assert "none" not in hist
