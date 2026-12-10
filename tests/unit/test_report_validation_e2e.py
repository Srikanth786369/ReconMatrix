"""End-to-end: a real report generation drops filename-only false positives and carries
the secret-viewer fields, exercising the generator → aggregations → exporters path."""

from __future__ import annotations

from pathlib import Path

import pytest

from reconmatrix.core.domain.finding import InterestingFinding
from reconmatrix.core.domain.host import Host
from reconmatrix.core.domain.secret import Secret
from reconmatrix.core.domain.target import Target
from reconmatrix.core.domain.url import URL
from reconmatrix.core.enums import FindingType
from reconmatrix.infrastructure.persistence.db import create_session_factory
from reconmatrix.infrastructure.persistence.repositories.bundle import RepositoryBundle
from reconmatrix.infrastructure.workspace.workspace import Workspace
from reconmatrix.reporting.generator import ReportGenerator


@pytest.fixture
def repos(tmp_path: Path) -> RepositoryBundle:
    session = create_session_factory(tmp_path / "e2e.db")()
    bundle = RepositoryBundle.create(session, scan_id="scan-1")
    bundle.scan.create("scan-1", Target.from_string("example.com"))
    bundle.commit()
    return bundle


def _url(path: str, status: int, ctype: str) -> URL:
    u = f"https://example.com{path}"
    return URL(
        raw_url=u,
        normalized_url=u,
        scheme="https",
        host="example.com",
        path=path,
        status_code=status,
        content_type=ctype,
        is_alive=status < 400,
    )


def _backup_finding(path: str) -> InterestingFinding:
    u = f"https://example.com{path}"
    return InterestingFinding(
        finding_type=FindingType.BACKUP_FILE,
        url=u,
        evidence=u,
        source_plugin="interesting-finding-detector",
    )


def test_report_drops_fake_backup_keeps_real(repos: RepositoryBundle, tmp_path: Path) -> None:
    repos.hosts.upsert(Host(url="https://example.com", is_live=True))
    # A fake backup: /backup.sql returns the HTML app shell (Cannot GET) — must be dropped.
    repos.urls.upsert(_url("/backup.sql", 200, "text/html"))
    # A real backup: /db.sql returns a SQL dump — must be kept.
    repos.urls.upsert(_url("/db.sql", 200, "application/sql"))
    repos.findings.add(_backup_finding("/backup.sql"))
    repos.findings.add(_backup_finding("/db.sql"))
    repos.commit()

    workspace = Workspace.create(tmp_path / "ws", "example.com", "scan-1")
    data = ReportGenerator(workspace, repos, "scan-1").collect()

    finding_urls = {f["url"] for f in data["findings"]}
    assert "https://example.com/db.sql" in finding_urls  # real one kept
    assert "https://example.com/backup.sql" not in finding_urls  # fake one dropped
    assert data["stats"]["interesting_findings"] == 1  # stat reflects the filtered set


def test_report_carries_secret_viewer_fields(repos: RepositoryBundle, tmp_path: Path) -> None:
    repos.hosts.upsert(Host(url="https://example.com", is_live=True))
    repos.secrets.upsert(
        Secret(
            secret_type="Google API Key",
            masked_value="AIza…XY (39)",
            value_hash="hash1",
            confidence=85,
            severity="high",
            source="https://example.com/app.js",
            line_number=12,
            snippet="→    12  const KEY = \"AIza…XY (39)\"",
            source_plugin="secret-scanner",
        )
    )
    repos.commit()

    workspace = Workspace.create(tmp_path / "ws2", "example.com", "scan-1")
    gen = ReportGenerator(workspace, repos, "scan-1")
    gen.generate_all(historical_diff=False)

    # The dashboard secrets aggregate should carry the viewer fields (snippet/source/line).
    data = gen.collect()
    from reconmatrix.reporting.aggregations import secrets_summary

    summary = secrets_summary(data["findings"], data["secrets"])
    sample = summary["samples"][0]
    assert sample["source"] == "https://example.com/app.js"
    assert sample["line"] == 12
    assert "AIza…XY" in sample["snippet"]
    assert "AIzaSy" not in sample["snippet"]  # raw never present

    # All six report formats generated.
    reports = workspace.reports_dir
    assert (reports / "report.html").exists()
    assert (reports / "report.json").exists()
    html = (reports / "report.html").read_text()
    assert "livenessCell" in html  # new liveness renderer inlined
    assert "secretDetail" in html  # secret viewer inlined
