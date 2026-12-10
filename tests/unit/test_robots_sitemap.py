"""robots.txt / sitemap.xml intelligence — pure parsers + the plugin that scopes,
classifies, and records discovered paths/URLs."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from reconmatrix.application.services import http_client
from reconmatrix.application.services.robots_sitemap import parse_robots, parse_sitemap
from reconmatrix.core.domain.host import Host
from reconmatrix.core.domain.target import Target
from reconmatrix.core.enums import URLCategory
from reconmatrix.infrastructure.persistence.db import create_session_factory
from reconmatrix.infrastructure.persistence.repositories.bundle import RepositoryBundle
from reconmatrix.infrastructure.workspace.workspace import Workspace
from reconmatrix.plugins.robots.robots_sitemap import RobotsSitemapPlugin


def test_parse_robots() -> None:
    text = (
        "User-agent: *\n"
        "Disallow: /admin/\n"
        "Disallow: /images/\n"
        "Allow: /public/\n"
        "Sitemap: https://example.com/sitemap.xml\n"
    )
    analysis = parse_robots(text)
    assert "/admin/" in analysis.disallow
    assert "/images/" in analysis.disallow
    assert analysis.sitemaps == ["https://example.com/sitemap.xml"]
    assert "/admin/" in analysis.interesting
    assert "/images/" not in analysis.interesting  # not interesting


def test_parse_sitemap_urlset() -> None:
    xml = """<?xml version="1.0"?>
    <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
      <url><loc>https://example.com/admin</loc><priority>0.9</priority></url>
      <url><loc>https://example.com/about</loc><lastmod>2026-07-18</lastmod></url>
    </urlset>"""
    entries, nested = parse_sitemap(xml)
    assert nested == []
    locs = {e.loc for e in entries}
    assert "https://example.com/admin" in locs
    assert "https://example.com/about" in locs


def test_parse_sitemap_index() -> None:
    xml = """<?xml version="1.0"?>
    <sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
      <sitemap><loc>https://example.com/sitemap-1.xml</loc></sitemap>
    </sitemapindex>"""
    entries, nested = parse_sitemap(xml)
    assert entries == []
    assert nested == ["https://example.com/sitemap-1.xml"]


def test_plugin_scopes_classifies_and_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = create_session_factory(tmp_path / "t.db")()
    repos = RepositoryBundle.create(session, "s")
    repos.scan.create("s", Target.from_string("example.com"))
    repos.hosts.upsert(Host(url="https://example.com", is_live=True))
    repos.commit()

    robots = "User-agent: *\nDisallow: /admin/\nSitemap: https://example.com/sitemap.xml\n"
    sitemap = (
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        "<url><loc>https://example.com/login</loc></url>"
        "<url><loc>https://evil.com/out-of-scope</loc></url>"  # dropped by scope
        "</urlset>"
    )

    def fake_fetch_text(url: str, **kwargs: object) -> str | None:
        if url.endswith("/robots.txt"):
            return robots
        if url.endswith("/sitemap.xml"):
            return sitemap
        return None

    monkeypatch.setattr(http_client, "fetch_text", fake_fetch_text)

    workspace = Workspace.create(tmp_path, "example.com", "s")
    ctx = SimpleNamespace(
        repos=repos, config=None, workspace=workspace, target=Target.from_string("example.com")
    )
    plugin = RobotsSitemapPlugin()
    command = plugin.prepare(ctx)
    assert command is not None
    raw = asyncio.run(plugin.run(command, ctx))
    plugin.report(list(plugin.parse(raw)), ctx)

    urls = {u.normalized_url for u in repos.urls.list_all()}
    assert "https://example.com/login" in urls  # in-scope sitemap URL ingested
    assert not any("evil.com" in u for u in urls)  # out-of-scope dropped

    # robots Disallow /admin/ -> interesting -> classified admin URL + finding
    admin_urls = {
        u.normalized_url for u in repos.urls.list_all() if URLCategory.ADMIN in u.categories
    }
    assert any("/admin" in u for u in admin_urls)
    assert any(f.note == "disallowed in robots.txt" for f in repos.findings.list_all())

    # analysis files written
    robots_json = json.loads(workspace.export_path("robots_analysis.json").read_text())
    assert "https://example.com" in robots_json
    assert workspace.export_path("sitemap_analysis.json").exists()
