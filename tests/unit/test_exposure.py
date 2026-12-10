"""Phase 13.4-13.8 exposure discovery: the content-validation ruleset (the SPA catch-all
defence), domain-derived backup candidates, and the probe plugin parse/report."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from reconmatrix.application.pipeline.stage import STAGE_DEPENDENCIES, validate_dag
from reconmatrix.application.plugins.result import RawOutput
from reconmatrix.application.services.exposure_rules import (
    ExposureRule,
    backup_candidates,
    is_exposed,
)
from reconmatrix.core.domain.target import Target
from reconmatrix.core.enums import PipelineStage
from reconmatrix.infrastructure.persistence.db import create_session_factory
from reconmatrix.infrastructure.persistence.repositories.bundle import RepositoryBundle
from reconmatrix.plugins.exposure.sensitive_files import SensitiveFileProbePlugin


def _rule(kind: str, ftype: str = "config_exposure") -> ExposureRule:
    return ExposureRule(path="/x", finding_type=ftype, severity="high", kind=kind)


def test_non_200_is_never_exposed() -> None:
    assert is_exposed(_rule("text"), 404, "text/plain", "not found") is False
    assert is_exposed(_rule("git_head"), 403, "", "") is False


def test_spa_catchall_html_is_rejected() -> None:
    html = "<!doctype html><html><head></head><body>app</body></html>"
    assert is_exposed(_rule("env"), 200, "text/html", html) is False
    assert is_exposed(_rule("binary"), 200, "text/html", html) is False
    assert is_exposed(_rule("config"), 200, "text/html", html) is False


def test_git_head_and_config_validation() -> None:
    assert is_exposed(_rule("git_head"), 200, "text/plain", "ref: refs/heads/main\n") is True
    assert is_exposed(_rule("git_head"), 200, "text/plain", "hello world") is False
    git_config = "[core]\n\trepositoryformatversion = 0"
    assert is_exposed(_rule("git_config"), 200, "text/plain", git_config) is True


def test_env_and_config_validation() -> None:
    assert is_exposed(_rule("env"), 200, "text/plain", "DB_PASSWORD=secret\nAPI_KEY=x") is True
    assert is_exposed(_rule("env"), 200, "text/plain", "just some prose here") is False
    assert is_exposed(_rule("config"), 200, "application/x-httpd-php", "<?php $pw='x';") is True


def test_json_and_xml_and_binary_validation() -> None:
    assert is_exposed(_rule("json"), 200, "application/json", '{"a": 1}') is True
    assert is_exposed(_rule("json"), 200, "application/json", "not json") is False
    assert is_exposed(_rule("xml"), 200, "application/xml", '<?xml version="1.0"?><urlset>') is True
    assert is_exposed(_rule("binary"), 200, "application/zip", "PK\x03\x04binarydata") is True


def test_robots_validation() -> None:
    assert is_exposed(_rule("robots", "sensitive_file"), 200, "text/plain",
                      "User-agent: *\nDisallow: /admin") is True
    assert is_exposed(_rule("robots", "sensitive_file"), 200, "text/html",
                      "<html>nope</html>") is False


def test_backup_candidates_from_domain() -> None:
    paths = {r.path for r in backup_candidates("example.com")}
    assert "/example.com.zip" in paths
    assert "/example.zip" in paths
    assert "/example.sql" in paths
    assert all(r.finding_type == "backup_file" for r in backup_candidates("example.com"))


def test_plugin_parse_and_report(tmp_path: Path) -> None:
    log = tmp_path / "sensitive-files.log"
    log.write_text(
        "\n".join(
            json.dumps(d)
            for d in [
                {"finding_type": "git_exposure", "url": "https://x/.git/config",
                 "severity": "high", "status": 200, "content_type": "text/plain"},
                {"finding_type": "sensitive_file", "url": "https://x/robots.txt",
                 "severity": "info", "status": 200, "content_type": "text/plain"},
            ]
        )
        + "\n"
    )
    raw = RawOutput("sensitive-files", log, exit_code=0, duration_seconds=0.1, line_count=2)
    findings = list(SensitiveFileProbePlugin().parse(raw))
    assert {f.finding_type.value for f in findings} == {"git_exposure", "sensitive_file"}
    assert findings[0].evidence == "https://x/.git/config"

    repos = RepositoryBundle.create(create_session_factory(tmp_path / "t.db")(), "s")
    repos.scan.create("s", Target.from_string("example.com"))
    repos.commit()
    ctx = SimpleNamespace(repos=repos)
    assert SensitiveFileProbePlugin().report(findings, ctx) == 2
    assert len(repos.findings.list_all()) == 2


def test_exposure_stage_wired() -> None:
    validate_dag()
    assert PipelineStage.LIVE_HOST_DETECTION in STAGE_DEPENDENCIES[PipelineStage.EXPOSURE_DISCOVERY]
    assert PipelineStage.EXPOSURE_DISCOVERY in STAGE_DEPENDENCIES[PipelineStage.REPORT_GENERATION]
