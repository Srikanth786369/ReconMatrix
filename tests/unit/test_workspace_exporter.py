"""WorkspaceExporter writes are always regenerated from the DB — these tests check
the on-disk file set/shape rather than every formatting detail.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from reconmatrix.core.domain.finding import InterestingFinding
from reconmatrix.core.domain.host import Host, IPAddress
from reconmatrix.core.domain.port import Port
from reconmatrix.core.domain.target import Target
from reconmatrix.core.domain.url import URL
from reconmatrix.core.enums import FindingType, URLCategory
from reconmatrix.infrastructure.persistence.db import create_session_factory
from reconmatrix.infrastructure.persistence.repositories.bundle import RepositoryBundle
from reconmatrix.infrastructure.workspace.exporters import WorkspaceExporter
from reconmatrix.infrastructure.workspace.workspace import Workspace


@pytest.fixture
def repos(tmp_path: Path) -> RepositoryBundle:
    session_factory = create_session_factory(tmp_path / "test.db")
    session = session_factory()
    bundle = RepositoryBundle.create(session, scan_id="scan-1")
    bundle.scan.create("scan-1", Target.from_string("example.com"))
    bundle.commit()
    return bundle


def test_export_all_writes_every_spec_file(tmp_path: Path, repos: RepositoryBundle) -> None:
    workspace = Workspace.create(tmp_path, "example.com", "scan-1")

    ip_id = repos.ips.upsert(IPAddress(address="1.2.3.4", asn_org="Cloudflare, Inc."))
    repos.hosts.upsert(Host(url="https://example.com", ip_address="1.2.3.4", is_live=True))
    repos.ports.upsert(Port(ip_address="1.2.3.4", port_number=443, source_plugin="naabu"), ip_id)
    url = URL.from_raw("https://example.com/admin", "https://example.com/admin", "gau")
    url.categories = {URLCategory.ADMIN}
    repos.urls.upsert(url)
    js_url = URL.from_raw("https://example.com/app.js", "https://example.com/app.js", "gau")
    repos.urls.upsert(js_url)
    repos.findings.add(
        InterestingFinding(
            finding_type=FindingType.ADMIN_PANEL,
            url="https://example.com/admin",
            evidence="https://example.com/admin",
            source_plugin="interesting-detector",
        )
    )
    repos.commit()

    WorkspaceExporter(workspace, repos).export_all()

    expected_files = [
        "subdomains.txt",
        "live_hosts.txt",
        "dns_records.json",
        "ports.txt",
        "services.txt",
        "origin_ips.txt",
        "asn.json",
        "technologies.json",
        "waf.json",
        "urls.txt",
        "classified_urls.json",
        "directories.txt",
        "javascript.txt",
        "javascript_endpoints.txt",
    ]
    for filename in expected_files:
        assert workspace.export_path(filename).exists(), f"missing {filename}"

    assert (workspace.stage_root / "interesting" / "findings.json").exists()
    assert (workspace.stage_root / "interesting" / "summary.txt").exists()

    assert "https://example.com" in workspace.export_path("live_hosts.txt").read_text()
    assert "1.2.3.4:443/tcp" in workspace.export_path("ports.txt").read_text()
    assert "1.2.3.4" in workspace.export_path("origin_ips.txt").read_text()
    assert "app.js" in workspace.export_path("javascript.txt").read_text()

    classified = json.loads(workspace.export_path("classified_urls.json").read_text())
    assert classified["admin"] == ["https://example.com/admin"]

    asn = json.loads(workspace.export_path("asn.json").read_text())
    assert asn["1.2.3.4"]["asn_org"] == "Cloudflare, Inc."
