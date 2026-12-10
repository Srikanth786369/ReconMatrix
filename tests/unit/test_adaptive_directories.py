"""AdaptiveDirectoryDiscoveryPlugin — recursion off resolved dirs + framework paths, with
the soft-404 baseline calibration. HTTP is faked so the test never touches the network.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace

import pytest

from reconmatrix.application.pipeline.stage import STAGE_DEPENDENCIES, validate_dag
from reconmatrix.application.services import http_client
from reconmatrix.core.domain.host import Host
from reconmatrix.core.domain.target import Target
from reconmatrix.core.domain.technology import Technology
from reconmatrix.core.enums import PipelineStage
from reconmatrix.infrastructure.persistence.db import create_session_factory
from reconmatrix.infrastructure.persistence.repositories.bundle import RepositoryBundle
from reconmatrix.infrastructure.persistence.repositories.directory_repo import DirectoryEntry
from reconmatrix.infrastructure.workspace.workspace import Workspace
from reconmatrix.plugins.directories.adaptive import AdaptiveDirectoryDiscoveryPlugin


def _cfg() -> SimpleNamespace:
    return SimpleNamespace(
        adaptive_directories=SimpleNamespace(
            enabled=True, max_hosts=15, max_probes=800, recursion_depth=2
        )
    )


def test_adaptive_stage_wired() -> None:
    validate_dag()
    deps = STAGE_DEPENDENCIES[PipelineStage.ADAPTIVE_DIRECTORY_DISCOVERY]
    assert PipelineStage.DIRECTORY_DISCOVERY in deps
    assert PipelineStage.TECHNOLOGY_DETECTION in deps
    assert PipelineStage.CMS_DETECTION in deps
    report_deps = STAGE_DEPENDENCIES[PipelineStage.REPORT_GENERATION]
    assert PipelineStage.ADAPTIVE_DIRECTORY_DISCOVERY in report_deps


def test_adaptive_recursion_and_framework_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = create_session_factory(tmp_path / "t.db")()
    repos = RepositoryBundle.create(session, "s")
    repos.scan.create("s", Target.from_string("example.com"))
    host_id = repos.hosts.upsert(Host(url="https://example.com", is_live=True))
    repos.technologies.upsert(
        Technology(host_url="https://example.com", name="WordPress", source_plugin="whatweb"),
        host_id,
    )
    # feroxbuster already found /admin — adaptive should expand it (never blind-walk).
    repos.directories.upsert(
        DirectoryEntry("https://example.com/admin", 200, 100, "feroxbuster")
    )
    repos.commit()

    def fake_fetch(url: str, **kwargs: object) -> http_client.HttpResponse:
        if "reconmatrix-nonexistent" in url:
            status, body = 404, "nope"
        elif url.endswith("/admin/login"):
            status, body = 200, "admin login form here"
        elif "/wp-admin" in url:
            status, body = 200, "wordpress dashboard admin area"
        else:
            status, body = 404, "not found"
        return http_client.HttpResponse(
            url=url, status=status, content_type="text/html", headers={}, body=body
        )

    monkeypatch.setattr(http_client, "fetch", fake_fetch)

    workspace = Workspace.create(tmp_path, "example.com", "s")
    ctx = SimpleNamespace(repos=repos, config=_cfg(), workspace=workspace)

    plugin = AdaptiveDirectoryDiscoveryPlugin()
    command = plugin.prepare(ctx)
    assert command is not None
    raw = asyncio.run(plugin.run(command, ctx))
    entries = list(plugin.parse(raw))
    plugin.report(entries, ctx)

    found = {e.url for e in repos.directories.list_all()}
    assert any(u.endswith("/admin/login") for u in found), found  # recursion child hit
    assert any("/wp-admin" in u for u in found), found  # framework-specific path hit


def test_adaptive_soft404_suppresses_catchall(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = create_session_factory(tmp_path / "t.db")()
    repos = RepositoryBundle.create(session, "s")
    repos.scan.create("s", Target.from_string("example.com"))
    host_id = repos.hosts.upsert(Host(url="https://example.com", is_live=True))
    repos.technologies.upsert(
        Technology(host_url="https://example.com", name="WordPress", source_plugin="whatweb"),
        host_id,
    )
    repos.directories.upsert(DirectoryEntry("https://example.com/admin", 200, 100, "ferox"))
    repos.commit()

    # A single-page-app that returns the same 200 body for *every* path (incl. baseline).
    def fake_fetch(url: str, **kwargs: object) -> http_client.HttpResponse:
        return http_client.HttpResponse(
            url=url, status=200, content_type="text/html", headers={}, body="<html>same app</html>"
        )

    monkeypatch.setattr(http_client, "fetch", fake_fetch)

    workspace = Workspace.create(tmp_path, "example.com", "s")
    ctx = SimpleNamespace(repos=repos, config=_cfg(), workspace=workspace)
    plugin = AdaptiveDirectoryDiscoveryPlugin()
    command = plugin.prepare(ctx)
    assert command is not None
    raw = asyncio.run(plugin.run(command, ctx))
    entries = list(plugin.parse(raw))

    # Every probe matches the catch-all baseline length -> no false-positive directories.
    assert entries == []
