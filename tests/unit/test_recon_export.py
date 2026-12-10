"""Downstream handoff: the versioned recon_export.json contract and the scope gate on the
next-stage target lists — out-of-scope assets never reach a testing tool as targets."""

from __future__ import annotations

import json
from pathlib import Path

from reconmatrix.application.services.normalizer import normalize_url
from reconmatrix.core.domain.finding import InterestingFinding
from reconmatrix.core.domain.javascript_endpoint import JavascriptEndpoint
from reconmatrix.core.domain.target import Target
from reconmatrix.core.domain.url import URL
from reconmatrix.core.enums import FindingType
from reconmatrix.infrastructure.persistence.db import create_session_factory
from reconmatrix.infrastructure.persistence.repositories.bundle import RepositoryBundle
from reconmatrix.infrastructure.workspace.next_stage import NextStageExporter
from reconmatrix.infrastructure.workspace.workspace import Workspace
from reconmatrix.reporting.recon_export import SCHEMA, build_recon_export, write_recon_export


def _data() -> dict[str, object]:
    return {
        "scan": {"id": "s1", "target": "example.com", "status": "completed",
                 "started_at": "2026-10-22T00:00:00", "finished_at": None, "extra": "x"},
        "hosts": [
            {"url": "https://www.example.com", "ip_address": "1.2.3.4", "status_code": 200,
             "title": "Home", "is_live": True},
            {"url": "https://cdn.thirdparty.net", "is_live": True},
        ],
        "urls": [
            {"normalized_url": "https://example.com/search?q=1", "raw_url":
             "https://example.com/search?q=1", "host": "example.com", "query_keys": ["q"],
             "categories": [], "source_plugins": ["katana", "gau"], "status_code": 200},
            {"normalized_url": "https://dev.internal.example.com/x", "host":
             "dev.internal.example.com", "query_keys": [], "source_plugins": ["gau"]},
        ],
        "classified_urls": {},
        "javascript_endpoints": [],
        "javascript_files": ["https://example.com/app.js", "https://cdn.thirdparty.net/x.js"],
        "findings": [
            {"finding_type": "env_exposure", "url": "https://example.com/.env",
             "evidence": "https://example.com/.env", "source_plugin": "sensitive-files",
             "validation": "confirmed", "validation_reason": "content validated",
             "confidence": 90, "status_code": 200},
        ],
        "finding_candidates": [
            {"finding_type": "admin_panel", "url": "https://example.com/admin",
             "evidence": "https://example.com/admin", "source_plugin": "robots-sitemap",
             "validation": "candidate", "validation_reason": "HTTP 403 — access denied"},
        ],
        "ports": [{"ip_address": "1.2.3.4", "port_number": 443, "protocol": "tcp"}],
        "services": [],
    }


def _scope():  # type: ignore[no-untyped-def]
    return Target.from_string("*.example.com", ["*.internal.example.com"]).scope


def test_export_is_versioned_scoped_and_deterministic() -> None:
    first = build_recon_export(_data(), _scope(), "0.1.0")
    again = build_recon_export(_data(), _scope(), "0.1.0")
    assert json.dumps(first, sort_keys=True) == json.dumps(again, sort_keys=True)
    assert first["schema"] == SCHEMA and first["schema_version"] == "1.1"
    assert first["scan"] == {"id": "s1", "target": "example.com", "status": "completed",
                             "started_at": "2026-10-22T00:00:00", "finished_at": None}
    # third-party host, excluded host, and third-party JS never become targets
    assert [h["url"] for h in first["hosts"]] == ["https://www.example.com"]
    assert [u["url"] for u in first["urls"]] == ["https://example.com/search?q=1"]
    assert first["javascript_files"] == ["https://example.com/app.js"]
    assert first["scope"]["out_of_scope_dropped"] == 3
    assert first["scope"]["excluded_patterns"] == ["*.internal.example.com"]
    # provenance + parameter extraction preserved
    assert first["urls"][0]["sources"] == ["gau", "katana"]
    assert first["parameterized_urls"] == [
        {"url": "https://example.com/search?q=1", "parameters": ["q"]}
    ]
    # validated findings and unvalidated candidates are kept apart, with their evidence
    assert first["findings"][0]["severity"] == "critical"
    assert first["findings"][0]["validation"] == "confirmed"
    assert first["finding_candidates"][0]["validation_reason"].startswith("HTTP 403")


def test_write_recon_export_creates_valid_json(tmp_path: Path) -> None:
    path = tmp_path / "next-stage" / "recon_export.json"
    write_recon_export(path, build_recon_export(_data(), _scope(), "0.1.0"))
    assert json.loads(path.read_text())["schema"] == SCHEMA


def test_next_stage_lists_drop_out_of_scope_targets(tmp_path: Path) -> None:
    session = create_session_factory(tmp_path / "t.db")()
    repos = RepositoryBundle.create(session, scan_id="s1")
    repos.scan.create("s1", Target.from_string("*.example.com", ["*.internal.example.com"]))
    # Stored WITHOUT the URL scope filter — simulating an older DB / JS-extracted values.
    for raw in ("https://example.com/item?id=1", "https://evil.net/item?id=1",
                "https://db.internal.example.com/q?id=2"):
        repos.urls.upsert(URL.from_raw(raw, normalize_url(raw), "gau"))
    repos.js_endpoints.upsert(JavascriptEndpoint(
        source_url="https://example.com/app.js", endpoint="wss://ws.pusherapp.com/app",
        category="websocket"))
    repos.js_endpoints.upsert(JavascriptEndpoint(
        source_url="https://example.com/app.js", endpoint="wss://live.example.com/feed",
        category="websocket"))
    repos.findings.add(InterestingFinding(
        finding_type=FindingType.ADMIN_PANEL, url="https://other.org/admin",
        evidence="https://other.org/admin", source_plugin="robots-sitemap"))
    repos.commit()

    workspace = Workspace.create(tmp_path / "ws", "example.com", "s1")
    exporter = NextStageExporter(workspace, repos)
    exporter.export_all()
    read = lambda name: workspace.next_stage_path(name).read_text().split()  # noqa: E731
    assert read("parameter_urls.txt") == ["https://example.com/item?id=1"]
    assert read("websocket.txt") == ["wss://live.example.com/feed"]
    assert "https://other.org/admin" not in read("admin_urls.txt")
    assert exporter.dropped_out_of_scope > 0
