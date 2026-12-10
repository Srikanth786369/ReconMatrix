"""Source-map intelligence: the pure parser/URL-resolver + the plugin that recovers
secrets and endpoints from a reachable *.map."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from reconmatrix.application.services import http_client
from reconmatrix.application.services.sourcemap import parse_source_map, sourcemap_url
from reconmatrix.core.domain.target import Target
from reconmatrix.core.domain.url import URL
from reconmatrix.infrastructure.persistence.db import create_session_factory
from reconmatrix.infrastructure.persistence.repositories.bundle import RepositoryBundle
from reconmatrix.infrastructure.workspace.workspace import Workspace
from reconmatrix.plugins.javascript.sourcemaps import SourceMapIntelPlugin


def test_parse_valid_source_map() -> None:
    text = json.dumps(
        {
            "version": 3,
            "sources": ["src/app.js"],
            "sourcesContent": ["const x=1;"],
            "mappings": "AAAA",
        }
    )
    sm = parse_source_map(text)
    assert sm is not None
    assert sm.sources == ["src/app.js"]
    assert sm.contents == ["const x=1;"]


def test_parse_rejects_plain_json() -> None:
    assert parse_source_map('{"data": [1, 2, 3]}') is None  # no mappings/sources
    assert parse_source_map("not json") is None


def test_sourcemap_url_resolution() -> None:
    body = "console.log(1)\n//# sourceMappingURL=app.min.js.map"
    assert sourcemap_url("https://x.com/js/app.min.js", body) == "https://x.com/js/app.min.js.map"
    inline = "//# sourceMappingURL=data:application/json;base64,e"
    assert sourcemap_url("https://x.com/a.js", inline) is None
    assert sourcemap_url("https://x.com/a.js", "no map here") is None


def test_plugin_recovers_secrets_and_endpoints(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = create_session_factory(tmp_path / "t.db")()
    repos = RepositoryBundle.create(session, "s")
    repos.scan.create("s", Target.from_string("example.com"))
    repos.urls.upsert(
        URL.from_raw("https://example.com/app.min.js", "https://example.com/app.min.js", "gau")
    )
    repos.commit()

    recovered = (
        "const stripe='sk_" "live_51H8xYz2eZvKYlo2CabcdEfghIJ';\n"
        "fetch('/api/v1/orders');\n"
    )
    source_map = json.dumps(
        {
            "version": 3,
            "sources": ["src/app.js"],
            "sourcesContent": [recovered],
            "mappings": "AAAA",
        }
    )

    def fake_fetch_text(url: str, **kwargs: object) -> str | None:
        return source_map if url.endswith(".map") else None

    monkeypatch.setattr(http_client, "fetch_text", fake_fetch_text)

    workspace = Workspace.create(tmp_path, "example.com", "s")
    ctx = SimpleNamespace(repos=repos, config=None, workspace=workspace)
    plugin = SourceMapIntelPlugin()
    command = plugin.prepare(ctx)
    assert command is not None
    raw = asyncio.run(plugin.run(command, ctx))
    records = list(plugin.parse(raw))
    plugin.report(records, ctx)

    assert any("app.min.js.map" in f.evidence for f in repos.findings.list_all())
    assert any(s.secret_type.lower().startswith("stripe") for s in repos.secrets.list_all())
    assert any(e.endpoint == "/api/v1/orders" for e in repos.js_endpoints.list_all())
