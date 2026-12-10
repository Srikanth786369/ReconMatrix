"""Finding evidence pipeline: recorded severity/confidence survive persistence, standard
files never inflate risk, and JS inventories surface intel instead of empty rows."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from reconmatrix.application.services.exposure_rules import (
    EXPOSURE_RULES,
    content_severity,
)
from reconmatrix.application.services.risk_model import finding_severity
from reconmatrix.core.domain.finding import InterestingFinding
from reconmatrix.core.domain.target import Target
from reconmatrix.core.enums import FindingType, Severity
from reconmatrix.infrastructure.persistence.db import create_session_factory
from reconmatrix.infrastructure.persistence.repositories.bundle import RepositoryBundle
from reconmatrix.reporting.aggregations import javascript_file_inventory, risk_summary


@pytest.fixture
def repos(tmp_path: Path) -> RepositoryBundle:
    session = create_session_factory(tmp_path / "test.db")()
    bundle = RepositoryBundle.create(session, scan_id="scan-1")
    bundle.scan.create("scan-1", Target.from_string("example.com"))
    bundle.commit()
    return bundle


def _rule(path: str):  # type: ignore[no-untyped-def]
    return next(r for r in EXPOSURE_RULES if r.path == path)


def test_finding_url_and_evidence_fields_survive_roundtrip(repos: RepositoryBundle) -> None:
    # The URL was never added to the URL inventory (url_id NULL) — it used to read back
    # as None, losing the link and skipping validation.
    repos.findings.add(
        InterestingFinding(
            finding_type=FindingType.SENSITIVE_FILE,
            url="https://example.com/robots.txt",
            evidence="https://example.com/robots.txt",
            source_plugin="sensitive-files",
            severity=Severity.INFO,
            confidence=90,
            status_code=200,
        )
    )
    repos.commit()
    (finding,) = repos.findings.list_all()
    assert finding.url == "https://example.com/robots.txt"
    assert finding.severity is Severity.INFO
    assert finding.confidence == 90
    assert finding.status_code == 200


def test_old_database_gains_finding_evidence_columns(tmp_path: Path) -> None:
    db = tmp_path / "old.db"
    with sqlite3.connect(db) as conn:
        conn.execute(
            "CREATE TABLE interesting_finding (id INTEGER PRIMARY KEY, scan_id VARCHAR,"
            " url_id INTEGER, finding_type VARCHAR, evidence VARCHAR, note VARCHAR,"
            " source_plugin VARCHAR)"
        )
        conn.execute(
            "INSERT INTO interesting_finding VALUES (1,'s','',"
            "'admin_panel','https://x/admin',NULL,'interesting-finding-detector')"
        )
    create_session_factory(db)  # runs the additive migration
    with sqlite3.connect(db) as conn:
        cols = {row[1] for row in conn.execute("PRAGMA table_info(interesting_finding)")}
        kept = conn.execute("SELECT evidence FROM interesting_finding").fetchall()
    assert {"url", "severity", "confidence", "status_code"} <= cols
    assert kept == [("https://x/admin",)]  # existing rows are preserved


def test_recorded_severity_overrides_type_baseline() -> None:
    robots = {"finding_type": "sensitive_file", "severity": "info"}
    assert finding_severity(robots) is Severity.INFO
    assert finding_severity({"finding_type": "sensitive_file"}) is Severity.MEDIUM
    assert finding_severity({"finding_type": "env_exposure", "severity": "bogus"}) is (
        Severity.CRITICAL
    )


def test_standard_files_do_not_raise_the_risk_score() -> None:
    standard = [
        {"finding_type": "sensitive_file", "severity": "info", "evidence": f"https://x{p}"}
        for p in ("/robots.txt", "/.well-known/security.txt", "/manifest.json")
    ]
    risk = risk_summary(standard)
    assert risk["score"] == 0
    assert risk["counts"]["medium"] == 0


@pytest.mark.parametrize(
    ("path", "body", "expected"),
    [
        ("/crossdomain.xml", '<allow-access-from domain="*.example.com"/>', "info"),
        ("/crossdomain.xml", '<allow-access-from domain="*"/>', "low"),
        ("/clientaccesspolicy.xml", "<domain uri='*'/>", "low"),
        ("/robots.txt", "User-agent: *\nDisallow: /admin", "info"),
        ("/.well-known/assetlinks.json", "[]", "info"),
    ],
)
def test_content_severity_of_well_known_files(path: str, body: str, expected: str) -> None:
    assert content_severity(_rule(path), body) == expected


def _js(url: str, digest: str | None) -> dict[str, object]:
    return {"path": url.split("example.com")[1], "raw_url": url, "normalized_url": url,
            "content_hash": digest, "status_code": 200}


def test_js_inventory_flags_intel_and_merges_identical_aliases() -> None:
    urls = [
        _js("https://cdn1.example.com/app.js", "h1"),
        _js("https://cdn2.example.com/app.js", "h1"),  # same bytes, other CDN alias
        _js("https://example.com/app.v2.js", "h2"),  # different content → stays separate
        _js("https://example.com/vendor.js", None),
    ]
    endpoints = [
        {"source_url": "https://cdn2.example.com/app.js", "category": "rest_api",
         "endpoint": "/api/v1/users"},
        {"source_url": "https://example.com/vendor.js", "category": "import",
         "endpoint": "./chunk"},
    ]
    rows = {r["url"]: r for r in javascript_file_inventory(urls, endpoints)}
    # The alias that carried the extraction is the canonical row; its twin is folded in.
    assert set(rows) == {
        "https://cdn2.example.com/app.js",
        "https://example.com/app.v2.js",
        "https://example.com/vendor.js",
    }
    assert rows["https://cdn2.example.com/app.js"]["aliases"] == ["https://cdn1.example.com/app.js"]
    assert rows["https://cdn2.example.com/app.js"]["has_intelligence"] is True
    # A bare import token is module plumbing, not intelligence.
    assert rows["https://example.com/vendor.js"]["has_intelligence"] is False
    assert rows["https://example.com/app.v2.js"]["has_intelligence"] is False
