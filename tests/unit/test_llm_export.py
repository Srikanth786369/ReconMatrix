"""LlmExporter tests — llm_context.md summary + chunked llm_js_bundle_*.js, both derived
from already-collected scan data (no network)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from reconmatrix.core.domain.finding import InterestingFinding
from reconmatrix.core.domain.host import Host
from reconmatrix.core.domain.target import Target
from reconmatrix.core.domain.url import URL
from reconmatrix.core.enums import FindingType, URLCategory
from reconmatrix.infrastructure.persistence.db import create_session_factory
from reconmatrix.infrastructure.persistence.repositories.bundle import RepositoryBundle
from reconmatrix.infrastructure.workspace.workspace import Workspace
from reconmatrix.reporting import llm_export
from reconmatrix.reporting.dashboard import build_dashboard
from reconmatrix.reporting.generator import ReportGenerator
from reconmatrix.reporting.llm_export import LlmExporter


@pytest.fixture
def repos(tmp_path: Path) -> RepositoryBundle:
    session_factory = create_session_factory(tmp_path / "test.db")
    session = session_factory()
    bundle = RepositoryBundle.create(session, scan_id="scan-1")
    bundle.scan.create("scan-1", Target.from_string("example.com"))
    bundle.commit()
    return bundle


def _seed(repos: RepositoryBundle) -> None:
    repos.hosts.upsert(Host(url="https://example.com", is_live=True))
    admin = URL.from_raw("https://example.com/admin", "https://example.com/admin", "gau")
    admin.categories = {URLCategory.ADMIN}
    repos.urls.upsert(admin)
    param = URL.from_raw("https://example.com/item?id=5", "https://example.com/item?id=5", "gau")
    repos.urls.upsert(param)
    repos.findings.add(
        InterestingFinding(
            finding_type=FindingType.ENV_EXPOSURE,
            url="https://example.com/.env",
            evidence="https://example.com/.env",
            source_plugin="sensitive-files",
        )
    )
    repos.commit()


def _dashboard(workspace: Workspace, repos: RepositoryBundle) -> tuple[dict, dict]:
    data = ReportGenerator(workspace, repos, "scan-1").collect()
    return data, build_dashboard(data)


def test_llm_context_summarizes_scan(tmp_path: Path, repos: RepositoryBundle) -> None:
    workspace = Workspace.create(tmp_path, "example.com", "scan-1")
    _seed(repos)
    data, dashboard = _dashboard(workspace, repos)

    LlmExporter(workspace, data, dashboard).export()

    context = workspace.next_stage_path("llm_context.md").read_text()
    assert "LLM Context: example.com" in context
    assert "## Overview" in context
    assert "## Top Risks" in context  # the .env finding is a top risk
    assert "SQL-injection candidates: 1 URLs" in context  # id param routed
    assert "## Authentication & Admin" in context


def test_llm_js_bundle_delimited(tmp_path: Path, repos: RepositoryBundle) -> None:
    workspace = Workspace.create(tmp_path, "example.com", "scan-1")
    _seed(repos)
    log = workspace.raw_log_path("js-endpoints")
    log.write_text(
        json.dumps({"url": "https://example.com/app.js", "body": "const api='/v1/users';"})
        + "\n"
        + json.dumps({"url": "https://example.com/vendor.js", "body": "window.x=1;"})
        + "\n"
    )
    data, dashboard = _dashboard(workspace, repos)

    LlmExporter(workspace, data, dashboard).export()

    bundle = workspace.next_stage_path("llm_js_bundle_01.js").read_text()
    assert "========== FILE ==========" in bundle
    assert "https://example.com/app.js" in bundle
    assert "const api='/v1/users';" in bundle
    assert "https://example.com/vendor.js" in bundle


def test_llm_js_bundle_chunks_on_cap(
    tmp_path: Path, repos: RepositoryBundle, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = Workspace.create(tmp_path, "example.com", "scan-1")
    _seed(repos)
    log = workspace.raw_log_path("js-endpoints")
    log.write_text(
        "\n".join(
            json.dumps({"url": f"https://example.com/{i}.js", "body": f"var v{i}=1;"})
            for i in range(3)
        )
        + "\n"
    )
    data, dashboard = _dashboard(workspace, repos)

    # Force a tiny line cap so each file lands in its own bundle.
    monkeypatch.setattr(llm_export, "_MAX_BUNDLE_LINES", 3)
    LlmExporter(workspace, data, dashboard).export()

    bundles = sorted(workspace.next_stage_dir.glob("llm_js_bundle_*.js"))
    assert len(bundles) == 3


def _bundle_parts(workspace: Workspace) -> tuple[list[Path], str]:
    bundles = sorted(workspace.next_stage_dir.glob("llm_js_bundle_*.js"))
    text = "".join(b.read_text() for b in bundles)
    return bundles, text


def _reassemble(text: str, url: str) -> str:
    # Concatenate every block body for `url` in order (one block, or its "part i/n" blocks).
    pattern = re.compile(
        re.escape(llm_export._FILE_MARKER) + r"\n" + re.escape(url)
        + r"(?: \(part \d+/\d+, chars \d+-\d+\))?\n"
        + re.escape(llm_export._BLOCK_DELIM) + r"\n(.*?)\n" + re.escape(llm_export._BLOCK_DELIM)
        + r"\n",
        re.S,
    )
    return "".join(pattern.findall(text))


def test_oversized_js_is_split_never_truncated(
    tmp_path: Path, repos: RepositoryBundle, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = Workspace.create(tmp_path, "example.com", "scan-1")
    _seed(repos)
    multi_line = "".join(f"var a{i}='/api/v{i}';\n" for i in range(400))
    minified = "x=" + "é" * 30_000 + ";"  # one huge line, multi-byte characters
    workspace.raw_log_path("js-endpoints").write_text(
        json.dumps({"url": "https://example.com/big.js", "body": multi_line}) + "\n"
        + json.dumps({"url": "https://example.com/min.js", "body": minified}) + "\n"
        # identical body under a CDN alias → written once
        + json.dumps({"url": "https://cdn.example.com/min.js", "body": minified}) + "\n"
    )
    monkeypatch.setattr(llm_export, "_MAX_BUNDLE_BYTES", 8_000)
    monkeypatch.setattr(llm_export, "_MAX_BUNDLE_LINES", 50)
    data, dashboard = _dashboard(workspace, repos)
    LlmExporter(workspace, data, dashboard).export()

    bundles, text = _bundle_parts(workspace)
    for bundle in bundles:
        raw = bundle.read_bytes()
        assert len(raw) <= 8_000 and raw.count(b"\n") <= 50, bundle.name
        assert bundle.stat().st_mode & 0o777 == 0o600
    # every byte of both files survives, in order
    assert _reassemble(text, "https://example.com/big.js") == multi_line
    assert _reassemble(text, "https://example.com/min.js") == minified
    assert "(part 1/" in text and "chars 0-" in text
    assert "https://cdn.example.com/min.js" not in text
