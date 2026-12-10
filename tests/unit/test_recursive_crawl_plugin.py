"""Recursive-crawl plugin: seeds from the DB, crawls via a mocked HTTP client, and persists
discovered in-scope URLs and API endpoints (out-of-scope never stored)."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

import reconmatrix.application.services.http_client as http_client
from reconmatrix.application.plugins.base import ScanContext
from reconmatrix.application.plugins.process_runner import ProcessRunner
from reconmatrix.application.services.scope_matcher import ScopeMatcher
from reconmatrix.core.domain.host import Host
from reconmatrix.core.domain.target import Target
from reconmatrix.core.domain.url import URL
from reconmatrix.core.events import EventBus
from reconmatrix.infrastructure.config.settings import Settings
from reconmatrix.infrastructure.persistence.db import create_session_factory
from reconmatrix.infrastructure.persistence.repositories.bundle import RepositoryBundle
from reconmatrix.infrastructure.workspace.workspace import Workspace
from reconmatrix.plugins.crawl.recursive_crawl import RecursiveCrawlPlugin

PAGES = {
    "https://www.example.com/": ("text/html",
        '<a href="/about">About</a><a href="https://evil.net/x">Evil</a>'
        '<script src="/app.js"></script><a href="/openapi.json">spec</a>'),
    "https://www.example.com/about": ("text/html", "<p>about</p>"),
    "https://www.example.com/app.js": ("application/javascript", 'fetch("/api/v1/me")'),
    "https://www.example.com/api/v1/me": ("application/json", "{}"),
    "https://www.example.com/openapi.json": ("application/json",
        '{"openapi":"3.0.0","servers":[{"url":"https://www.example.com/api"}],'
        '"paths":{"/pets":{"get":{"parameters":[{"name":"limit"}]}}}}'),
}


@pytest.fixture
def ctx(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ScanContext:
    def fake_fetch(url: str, **kwargs: object) -> http_client.HttpResponse | None:
        if url not in PAGES:
            return None
        ct, body = PAGES[url]
        return http_client.HttpResponse(url=url, status=200, content_type=ct, headers={}, body=body)

    monkeypatch.setattr(http_client, "fetch", fake_fetch)
    target = Target.from_string("*.example.com")
    workspace = Workspace.create(tmp_path / "ws", "example.com", "scan-1")
    repos = RepositoryBundle.create(create_session_factory(workspace.db_path)(), "scan-1")
    repos.scan.create("scan-1", target)
    repos.urls.set_scope_filter(ScopeMatcher(target.scope).is_in_scope)
    repos.hosts.upsert(Host(url="https://www.example.com", is_live=True))
    repos.commit()
    # seed a collected URL too
    repos.urls.upsert(URL.from_raw("https://www.example.com", "https://www.example.com", "httpx"))
    repos.commit()
    # disable spec seeding of unrelated well-known paths to keep the asserts tight
    settings = Settings()
    settings.crawl.fetch_specs = True
    return ScanContext(
        scan_id="scan-1", target=target, workspace=workspace, config=settings,
        repos=repos, process_runner=ProcessRunner(), event_bus=EventBus(),
    )


def test_crawl_discovers_persists_and_enforces_scope(ctx: ScanContext) -> None:
    plugin = RecursiveCrawlPlugin()
    command = plugin.prepare(ctx)
    assert command is not None
    raw = asyncio.run(plugin.run(command, ctx))
    plugin.report(plugin.parse(raw), ctx)

    urls = {u.normalized_url for u in ctx.repos.urls.list_all()}
    assert "https://www.example.com/about" in urls
    assert "https://www.example.com/app.js" in urls
    assert "https://www.example.com/api/v1/me" in urls
    # out-of-scope reference never stored
    assert not any("evil.net" in u for u in urls)

    apis = {(a.method, a.endpoint): a for a in ctx.repos.api_endpoints.list_all()}
    assert ("GET", "https://www.example.com/api/pets") in apis
    pets = apis[("GET", "https://www.example.com/api/pets")]
    assert pets.api_type == "OpenAPI" and pets.parameters == ["limit"]
    assert pets.source.startswith("crawler:")
    assert raw.note and "crawled" in raw.note


def test_crawl_disabled_is_noop(ctx: ScanContext) -> None:
    ctx.config.crawl.enabled = False
    assert RecursiveCrawlPlugin().prepare(ctx) is None
