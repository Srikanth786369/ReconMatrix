"""Extra technology sources (Phase 13.1): JS-library fingerprinting, WebAnalyze parsing,
and the merged "detected by" provenance + confidence. Offline — no network/binary."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from reconmatrix.application.plugins.result import RawOutput
from reconmatrix.core.domain.host import Host
from reconmatrix.core.domain.target import Target
from reconmatrix.infrastructure.persistence.db import create_session_factory
from reconmatrix.infrastructure.persistence.repositories.bundle import RepositoryBundle
from reconmatrix.plugins.tech.js_libraries import JsLibraryFingerprintPlugin, fingerprint_js_library
from reconmatrix.plugins.tech.webanalyze import WebAnalyzePlugin
from reconmatrix.reporting import aggregations as agg


def test_fingerprint_js_library_names_and_versions() -> None:
    assert fingerprint_js_library("https://x/js/jquery-3.6.0.min.js") == (
        "jQuery",
        "JavaScript Library",
        "3.6.0",
    )
    cdn = fingerprint_js_library("https://code.jquery.com/jquery/3.6.0/jquery.min.js")
    assert cdn == ("jQuery", "JavaScript Library", "3.6.0")
    assert fingerprint_js_library("https://x/jquery-ui-1.12.1.min.js")[0] == "jQuery UI"
    assert fingerprint_js_library("https://x/react-dom.production.min.js")[0] == "React"
    assert fingerprint_js_library("https://x/vue.min.js")[0] == "Vue.js"
    assert fingerprint_js_library("https://x/_next/static/chunks/main.js")[0] == "Next.js"
    # bootstrap without an embedded version → name but no version
    assert fingerprint_js_library("https://x/css/bootstrap.min.js") == (
        "Bootstrap",
        "UI Framework",
        None,
    )
    # unrecognized / hashed bundle → nothing
    assert fingerprint_js_library("https://x/static/main.abc123.js") is None


def test_js_library_report_attributes_to_serving_host_only(tmp_path: Path) -> None:
    repos = RepositoryBundle.create(create_session_factory(tmp_path / "t.db")(), "s")
    repos.scan.create("s", Target.from_string("example.com"))
    repos.hosts.upsert(Host(url="https://www.example.com", is_live=True))
    repos.commit()
    from reconmatrix.core.domain.technology import Technology

    ctx = SimpleNamespace(repos=repos)
    parsed = [
        Technology(host_url="https://www.example.com", name="jQuery", version="3.6.0",
                   source_plugin="js-libraries"),
        # third-party CDN host that isn't a probed host → skipped, not mis-attributed
        Technology(host_url="https://cdnjs.cloudflare.com", name="Lodash",
                   source_plugin="js-libraries"),
    ]
    assert JsLibraryFingerprintPlugin().report(parsed, ctx) == 1
    stored = repos.technologies.list_all()
    assert len(stored) == 1
    assert stored[0].name == "jQuery"


def test_webanalyze_parse_tolerates_key_casing(tmp_path: Path) -> None:
    import json

    log = tmp_path / "webanalyze.log"
    log.write_text(
        json.dumps(
            {
                "hostname": "https://example.com",
                "matches": [
                    {
                        "app_name": "jQuery",
                        "version": "3.6.0",
                        "categories": ["JavaScript libraries"],
                    },
                    {"AppName": "Nginx", "Version": "", "Categories": ["Web servers"]},
                ],
            }
        )
        + "\n"
    )
    raw = RawOutput("webanalyze", log, exit_code=0, duration_seconds=0.1, line_count=1)
    techs = {t.name: t for t in WebAnalyzePlugin().parse(raw)}
    assert techs["jQuery"].version == "3.6.0"
    assert techs["jQuery"].category == "JavaScript libraries"
    assert techs["Nginx"].version is None
    assert all(t.source_plugin == "webanalyze" for t in techs.values())


def test_webanalyze_parse_skips_on_failure(tmp_path: Path) -> None:
    log = tmp_path / "webanalyze.log"
    log.write_text("garbage\n")
    raw = RawOutput("webanalyze", log, exit_code=1, duration_seconds=0.1, line_count=1)
    assert list(WebAnalyzePlugin().parse(raw)) == []


def test_merge_technologies_detected_by_and_confidence() -> None:
    rows = [
        {"name": "React", "host_url": "https://a", "source_plugin": "whatweb", "version": "18.2.0"},
        {"name": "react", "host_url": "https://a", "source_plugin": "js-libraries",
         "version": "18.2.0"},
        {"name": "React", "host_url": "https://b", "source_plugin": "webanalyze"},
    ]
    merged = agg.merge_technologies(rows)
    react = next(t for t in merged if t["name"].lower() == "react")
    # merged across three sources, two hosts
    assert set(react["detected_by"]) == {"WhatWeb", "JavaScript", "WebAnalyze"}
    assert react["host_count"] == 2
    assert react["version"] == "18.2.0"
    assert react["confidence"] >= 75  # multiple strong sources + version → high
    assert react["confidence_label"] == "high"
