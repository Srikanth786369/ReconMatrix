"""Risk-first foundation: the shared severity model and the risk_summary / recommendations
aggregations that let the dashboard lead with risk instead of raw data volume."""

from __future__ import annotations

from reconmatrix.application.services import risk_model as rm
from reconmatrix.core.enums import FindingType, Severity
from reconmatrix.reporting import aggregations as agg
from reconmatrix.reporting.dashboard import build_dashboard


def test_severity_for_finding_known_unknown_and_default() -> None:
    assert rm.severity_for_finding(FindingType.ENV_EXPOSURE) is Severity.CRITICAL
    assert rm.severity_for_finding("git_exposure") is Severity.HIGH
    assert rm.severity_for_finding(FindingType.LOGIN_PAGE) is Severity.INFO
    # Unknown / unmapped types fall back to LOW, never crash.
    assert rm.severity_for_finding("totally_unknown_type") is Severity.LOW


def test_severity_for_secret_normalizes() -> None:
    assert rm.severity_for_secret("Critical") is Severity.CRITICAL
    assert rm.severity_for_secret("high") is Severity.HIGH
    assert rm.severity_for_secret(None) is Severity.MEDIUM
    assert rm.severity_for_secret("nonsense") is Severity.MEDIUM


def test_severity_rank_orders_critical_highest() -> None:
    ranks = [rm.severity_rank(s) for s in rm.SEVERITY_ORDER]
    assert ranks == sorted(ranks, reverse=True)
    assert rm.severity_rank(Severity.CRITICAL) > rm.severity_rank(Severity.INFO)
    assert rm.severity_rank("bogus") == 0


def test_risk_summary_counts_scores_and_ranks() -> None:
    findings = [
        {"finding_type": "env_exposure", "evidence": "https://x/.env", "url": "https://x/.env",
         "source_plugin": "sensitive-files", "note": "env"},
        {"finding_type": "login_page", "evidence": "https://x/login", "source_plugin": "urls"},
        {"finding_type": "admin_panel", "evidence": "https://x/admin", "source_plugin": "urls"},
    ]
    secrets = [
        {"secret_type": "aws_access_key", "masked_value": "AKIA…XLQ", "severity": "high",
         "source": "https://x/app.js", "source_plugin": "secret-scanner"},
    ]
    takeover = [{"subdomain": "old.x.com", "note": "CNAME → S3; verify"}]

    summary = agg.risk_summary(findings, secrets, takeover)

    assert summary["counts"] == {"critical": 1, "high": 2, "medium": 1, "low": 0, "info": 1}
    assert summary["total"] == 5
    assert summary["actionable"] == 4  # everything except the single INFO login page
    assert summary["posture"] == "Severe"  # a critical is present
    assert 0 < summary["score"] <= 100
    # Ranked most-urgent first: the critical .env leads.
    assert summary["items"][0]["severity"] == "critical"
    ranks = [i["rank"] for i in summary["items"]]
    assert ranks == sorted(ranks, reverse=True)


def test_risk_summary_empty_is_clean() -> None:
    summary = agg.risk_summary([], [], [])
    assert summary["total"] == 0
    assert summary["score"] == 0
    assert summary["posture"] == "Clean"
    assert summary["items"] == []


def test_risk_summary_top_cap() -> None:
    findings = [
        {"finding_type": "hidden_file", "evidence": f"https://x/{i}", "source_plugin": "p"}
        for i in range(60)
    ]
    summary = agg.risk_summary(findings, [], [], top=10)
    assert summary["total"] == 60
    assert len(summary["items"]) == 10


def test_recommendations_only_emit_on_triggers_and_rank() -> None:
    findings = [{"finding_type": "env_exposure", "evidence": "https://x/.env",
                 "source_plugin": "sensitive-files"}]
    secrets = [{"secret_type": "stripe", "severity": "critical", "masked_value": "sk…",
                "source_plugin": "secret-scanner"}]
    takeover = [{"subdomain": "old.x.com", "note": "verify"}]
    classified = {"admin": ["https://x/admin"], "login": ["https://x/login"],
                  "graphql": ["https://x/graphql"], "upload": ["https://x/upload"]}
    cloud = {"public_bucket_count": 2, "cdn_ip_count": 3}
    security = {"missing": [{"label": "HSTS", "count": 4}], "hosts_analyzed": 5}

    recs = agg.recommendations(findings, secrets, takeover, classified, cloud, security)

    titles = {r["title"] for r in recs}
    assert "Review exposed source & configuration" in titles
    assert "Validate and rotate exposed credentials" in titles
    assert "Review public storage buckets" in titles
    assert "Verify dangling CNAMEs for takeover" in titles
    assert "Probe authorization on admin interfaces" in titles
    assert "Test API authorization" in titles
    # Ranked by severity then count.
    ranks = [r["rank"] for r in recs]
    assert ranks == sorted(ranks, reverse=True)

    # Nothing triggers → no recommendations.
    assert agg.recommendations([], [], [], {}, {}, {}) == []


def test_build_dashboard_emits_risk_payload_and_enriches_findings() -> None:
    """The risk rollup, recommendations, headline risk stats, and per-finding severity all
    reach the dashboard boot payload from a single build — the single-source-of-truth path."""
    data = {
        "scan": {"id": "s1", "target": "example.com", "status": "completed"},
        "findings": [
            {"finding_type": "env_exposure", "evidence": "https://x/.env",
             "url": "https://x/.env", "note": "env", "source_plugin": "sensitive-files"},
            {"finding_type": "login_page", "evidence": "https://x/login",
             "source_plugin": "urls"},
        ],
        "secrets": [
            {"secret_type": "aws_access_key", "masked_value": "AKIA…XLQ", "value_hash": "h",
             "confidence": 90, "severity": "high", "source": "https://x/app.js",
             "source_plugin": "secret-scanner"},
        ],
        "classified_urls": {"login": ["https://x/login"]},
    }
    boot = build_dashboard(data)["boot"]
    sections = build_dashboard(data)["sections"]

    risk = boot["aggregates"]["risk"]
    assert risk["counts"]["critical"] == 1  # the .env
    assert risk["counts"]["high"] == 1  # the secret
    assert risk["posture"] == "Severe"
    assert risk["score"] > 0

    assert boot["stats"]["risk_critical"] == 1
    assert boot["stats"]["risk_score"] == risk["score"]

    recs = boot["aggregates"]["recommendations"]
    titles = {r["title"] for r in recs}
    assert "Review exposed source & configuration" in titles
    assert "Validate and rotate exposed credentials" in titles

    # Findings section rows carry the shared-model severity (no client-side re-derivation).
    by_type = {f["finding_type"]: f for f in sections["findings"]}
    assert by_type["env_exposure"]["severity"] == "critical"
    assert by_type["login_page"]["severity"] == "info"
