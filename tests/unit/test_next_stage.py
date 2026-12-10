"""NextStageExporter tests — the tool-ready handoff tree is fully DB-derived, so these
check that each spec file is produced and routed to from the right DB rows.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from reconmatrix.core.domain.finding import InterestingFinding
from reconmatrix.core.domain.host import Host
from reconmatrix.core.domain.javascript_endpoint import JavascriptEndpoint
from reconmatrix.core.domain.target import Target
from reconmatrix.core.domain.url import URL
from reconmatrix.core.enums import FindingType, URLCategory
from reconmatrix.infrastructure.persistence.db import create_session_factory
from reconmatrix.infrastructure.persistence.repositories.bundle import RepositoryBundle
from reconmatrix.infrastructure.workspace.exporters import WorkspaceExporter
from reconmatrix.infrastructure.workspace.next_stage import NextStageExporter
from reconmatrix.infrastructure.workspace.workspace import Workspace


@pytest.fixture
def repos(tmp_path: Path) -> RepositoryBundle:
    session_factory = create_session_factory(tmp_path / "test.db")
    session = session_factory()
    bundle = RepositoryBundle.create(session, scan_id="scan-1")
    bundle.scan.create("scan-1", Target.from_string("example.com"))
    bundle.commit()
    return bundle


def _url(raw: str, *, categories: set[URLCategory] | None = None, status: int | None = None) -> URL:
    url = URL.from_raw(raw, raw, "gau")
    if categories:
        url.categories = categories
    if status is not None:
        url.status_code = status
    return url


def _seed(repos: RepositoryBundle) -> None:
    repos.hosts.upsert(Host(url="https://example.com", is_live=True))
    repos.urls.upsert(_url("https://example.com/admin", categories={URLCategory.ADMIN}))
    repos.urls.upsert(_url("https://example.com/login", categories={URLCategory.LOGIN}))
    repos.urls.upsert(_url("https://example.com/search?q=test", categories={URLCategory.SEARCH}))
    repos.urls.upsert(_url("https://example.com/item?id=5"))
    repos.urls.upsert(
        _url("https://example.com/download?file=report.pdf", categories={URLCategory.DOWNLOAD})
    )
    repos.urls.upsert(
        _url("https://example.com/api/v1/users", categories={URLCategory.API, URLCategory.REST})
    )
    repos.urls.upsert(_url("https://example.com/graphql", categories={URLCategory.GRAPHQL}))
    repos.urls.upsert(_url("https://example.com/old", status=404))
    repos.findings.add(
        InterestingFinding(
            finding_type=FindingType.ADMIN_PANEL,
            url="https://example.com/admin",
            evidence="https://example.com/admin",
            source_plugin="interesting-detector",
        )
    )
    repos.js_endpoints.upsert(
        JavascriptEndpoint(
            source_url="https://example.com/app.js", endpoint="/api/v2/orders", category="rest_api"
        )
    )
    repos.js_endpoints.upsert(
        JavascriptEndpoint(
            source_url="https://example.com/app.js",
            endpoint="wss://example.com/socket",
            category="websocket",
        )
    )
    repos.commit()


def test_export_all_writes_every_next_stage_file(tmp_path: Path, repos: RepositoryBundle) -> None:
    workspace = Workspace.create(tmp_path, "example.com", "scan-1")
    _seed(repos)

    NextStageExporter(workspace, repos).export_all()

    expected = [
        "admin_urls.txt", "login_urls.txt", "interesting_urls.txt", "parameter_urls.txt",
        "sqlmap_targets.txt", "dalfox_targets.txt", "commix_targets.txt", "ssrf_targets.txt",
        "lfi_targets.txt", "upload_urls.txt", "download_urls.txt", "graphql.txt",
        "websocket.txt", "api_endpoints.txt", "auth_endpoints.txt", "live_hosts.txt",
        "interesting_hosts.txt", "nuclei_targets.txt", "ffuf_admin.txt", "ffuf_backup.txt",
        "ffuf_upload.txt",
    ]
    for filename in expected:
        assert workspace.next_stage_path(filename).exists(), f"missing {filename}"


def _read(workspace: Workspace, name: str) -> list[str]:
    text = workspace.next_stage_path(name).read_text()
    return [line for line in text.splitlines() if line]


def test_injection_buckets_collapse_value_variations(
    tmp_path: Path, repos: RepositoryBundle
) -> None:
    """Injection-scanner target files keep one URL per injection point (host+path+param
    names), so a crawl's thousands of value-variations don't multiply scanner runtime —
    while parameter_urls.txt still records the full inventory for manual review."""
    workspace = Workspace.create(tmp_path, "example.com", "scan-1")
    repos.hosts.upsert(Host(url="https://example.com", is_live=True))
    # 50 value-variations of the same injection point (/search?q=…).
    for i in range(50):
        repos.urls.upsert(_url(f"https://example.com/search?q=term{i}"))
    # A genuinely distinct injection point (different path, same param name).
    repos.urls.upsert(_url("https://example.com/lookup?q=x"))
    repos.commit()

    NextStageExporter(workspace, repos).export_all()

    dalfox = _read(workspace, "dalfox_targets.txt")
    # The 50 /search?q= variations collapse to exactly one representative…
    assert len([u for u in dalfox if "/search?q=" in u]) == 1
    # …and the distinct /lookup?q= injection point survives.
    assert any("/lookup?q=" in u for u in dalfox)
    # The full parameterized inventory is untouched (51 distinct URLs).
    assert len(_read(workspace, "parameter_urls.txt")) >= 51


def test_next_stage_routing(tmp_path: Path, repos: RepositoryBundle) -> None:
    workspace = Workspace.create(tmp_path, "example.com", "scan-1")
    _seed(repos)
    NextStageExporter(workspace, repos).export_all()

    assert _read(workspace, "admin_urls.txt") == ["https://example.com/admin"]
    assert _read(workspace, "login_urls.txt") == ["https://example.com/login"]

    # Parameter classification routes URLs to the right tool file.
    assert "https://example.com/item?id=5" in _read(workspace, "sqlmap_targets.txt")
    assert "https://example.com/search?q=test" in _read(workspace, "dalfox_targets.txt")
    assert "https://example.com/download?file=report.pdf" in _read(workspace, "lfi_targets.txt")

    params = _read(workspace, "parameter_urls.txt")
    assert "https://example.com/item?id=5" in params
    assert "https://example.com/search?q=test" in params

    # API surface merges URL-classifier + JS-extracted endpoints.
    apis = _read(workspace, "api_endpoints.txt")
    assert "https://example.com/api/v1/users" in apis
    assert "/api/v2/orders" in apis

    assert "https://example.com/graphql" in _read(workspace, "graphql.txt")
    assert _read(workspace, "websocket.txt") == ["wss://example.com/socket"]

    # nuclei includes the live host + interesting URLs, excludes the 404 wall.
    nuclei = _read(workspace, "nuclei_targets.txt")
    assert "https://example.com" in nuclei
    assert "https://example.com/admin" in nuclei
    assert "https://example.com/old" not in nuclei

    assert _read(workspace, "live_hosts.txt") == ["https://example.com"]
    assert "https://example.com" in _read(workspace, "interesting_hosts.txt")
    assert all(line.endswith("FUZZ") for line in _read(workspace, "ffuf_admin.txt"))


def test_workspace_exporter_triggers_next_stage(tmp_path: Path, repos: RepositoryBundle) -> None:
    workspace = Workspace.create(tmp_path, "example.com", "scan-1")
    _seed(repos)

    WorkspaceExporter(workspace, repos).export_all()

    assert workspace.next_stage_dir.is_dir()
    assert "https://example.com/admin" in workspace.next_stage_path("admin_urls.txt").read_text()
