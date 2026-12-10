"""Screenshot OCR — the pure text-extraction service + the tesseract plugin that stores
OCR intelligence on the screenshot record and raises indicator findings."""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace

import pytest

import reconmatrix.plugins.screenshots.ocr as ocr_module
from reconmatrix.application.services.screenshot_ocr import extract_from_ocr
from reconmatrix.core.domain.host import Host
from reconmatrix.core.domain.screenshot import Screenshot
from reconmatrix.core.domain.target import Target
from reconmatrix.core.enums import FindingType
from reconmatrix.infrastructure.persistence.db import create_session_factory
from reconmatrix.infrastructure.persistence.repositories.bundle import RepositoryBundle
from reconmatrix.infrastructure.workspace.workspace import Workspace
from reconmatrix.plugins.screenshots.ocr import ScreenshotOcrPlugin

_SAMPLE = (
    "Admin Dashboard\n"
    "Username:\nPassword:\n"
    "Contact admin@corp.example.com\n"
    "Powered by nginx/1.18.0\n"
    "host db01.internal\n"
)


def test_extract_from_ocr() -> None:
    result = extract_from_ocr(_SAMPLE)
    assert "admin@corp.example.com" in result["emails"]
    assert "nginx" in result["frameworks"]
    assert any("1.18.0" in v for v in result["versions"])
    assert "login_form" in result["indicators"]
    assert "admin_panel" in result["indicators"]
    assert "db01.internal" in result["internal_hosts"]


def test_extract_empty() -> None:
    assert extract_from_ocr("") == {}
    assert extract_from_ocr("   ") == {}


def test_plugin_stores_ocr_and_raises_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = create_session_factory(tmp_path / "t.db")()
    repos = RepositoryBundle.create(session, "s")
    repos.scan.create("s", Target.from_string("example.com"))
    host_id = repos.hosts.upsert(Host(url="https://example.com", is_live=True))
    repos.screenshots.upsert(
        Screenshot(host_url="https://example.com", file_path="screenshots/example.png"), host_id
    )
    repos.commit()

    monkeypatch.setattr(ocr_module, "_run_tesseract", lambda path: _SAMPLE)

    workspace = Workspace.create(tmp_path, "example.com", "s")
    ctx = SimpleNamespace(repos=repos, config=None, workspace=workspace)
    plugin = ScreenshotOcrPlugin()
    command = plugin.prepare(ctx)
    assert command is not None
    raw = asyncio.run(plugin.run(command, ctx))
    plugin.report(list(plugin.parse(raw)), ctx)

    shot = repos.screenshots.list_all()[0]
    assert shot.ocr.get("emails") == ["admin@corp.example.com"]
    assert shot.status == "ocr"

    finding_types = {f.finding_type for f in repos.findings.list_all()}
    assert FindingType.ADMIN_PANEL in finding_types
    assert FindingType.LOGIN_PAGE in finding_types
