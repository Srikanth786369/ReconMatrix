"""Phase 15 professional CLI: plugin enable/disable state, and the workspace-oriented
commands (report/stats/api/workspace/cache/update/doctor --fix)."""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

import reconmatrix.application.plugins.state as state_mod
from reconmatrix.application.plugins.state import PluginState
from reconmatrix.bootstrap import build_default_registry
from reconmatrix.cli.app import app
from reconmatrix.core.domain.host import Host
from reconmatrix.core.domain.target import Target
from reconmatrix.infrastructure.persistence.db import create_session_factory
from reconmatrix.infrastructure.persistence.repositories.bundle import RepositoryBundle
from reconmatrix.infrastructure.workspace.workspace import Workspace

runner = CliRunner()


def test_plugin_state_roundtrip(tmp_path: Path) -> None:
    path = tmp_path / "plugins.json"
    state = PluginState.load(path)
    assert state.is_enabled("cloud-buckets")
    state.disable("cloud-buckets")
    state.save()
    reloaded = PluginState.load(path)
    assert not reloaded.is_enabled("cloud-buckets")
    reloaded.enable("cloud-buckets")
    reloaded.save()
    assert PluginState.load(path).is_enabled("cloud-buckets")


def test_build_registry_skips_disabled() -> None:
    registry = build_default_registry({"cloud-buckets", "secret-scanner"})
    names = {p.name for p in registry.all_plugins()}
    assert "cloud-buckets" not in names
    assert "secret-scanner" not in names
    assert "subfinder" in names  # others unaffected


def test_plugins_list_shows_version_and_state() -> None:
    result = runner.invoke(app, ["plugins", "list"])
    assert result.exit_code == 0
    assert "Version" in result.stdout
    assert "1.0.0" in result.stdout


def test_plugins_disable_enable_cli(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(state_mod, "_STATE_PATH", tmp_path / "plugins.json")
    assert runner.invoke(app, ["plugins", "disable", "cloud-buckets"]).exit_code == 0
    assert not PluginState.load().is_enabled("cloud-buckets")
    assert runner.invoke(app, ["plugins", "enable", "cloud-buckets"]).exit_code == 0
    assert PluginState.load().is_enabled("cloud-buckets")
    # unknown plugin errors out
    assert runner.invoke(app, ["plugins", "disable", "does-not-exist"]).exit_code == 1


def _make_workspace(tmp_path: Path) -> Workspace:
    ws = Workspace.create(tmp_path, "example.com", "abcdef12")
    repos = RepositoryBundle.create(create_session_factory(ws.db_path)(), "abcdef12")
    repos.scan.create("abcdef12", Target.from_string("example.com"))
    repos.hosts.upsert(Host(url="https://www.example.com", is_live=True))
    repos.commit()
    return ws


def test_stats_and_report_and_update(tmp_path: Path) -> None:
    ws = _make_workspace(tmp_path)
    stats = runner.invoke(app, ["stats", str(ws.root)])
    assert stats.exit_code == 0
    assert "example.com" in stats.stdout

    report = runner.invoke(app, ["report", str(ws.root)])
    assert report.exit_code == 0
    assert (ws.reports_dir / "report.html").exists()

    up = runner.invoke(app, ["update"])
    assert up.exit_code == 0
    assert "ReconMatrix" in up.stdout


def test_workspace_list_and_cache(tmp_path: Path) -> None:
    ws = _make_workspace(tmp_path)
    # a raw artifact to be reported/cleared
    (ws.raw_dir / "subfinder.log").write_text("x\n")

    listing = runner.invoke(app, ["workspace", "list", "--output-dir", str(tmp_path)])
    assert listing.exit_code == 0
    assert "example.com" in listing.stdout

    info = runner.invoke(app, ["cache", "info", "--output-dir", str(tmp_path)])
    assert info.exit_code == 0

    cleared = runner.invoke(app, ["cache", "clear", str(ws.root)])
    assert cleared.exit_code == 0
    assert not (ws.raw_dir / "subfinder.log").exists()


def test_stats_missing_db_errors(tmp_path: Path) -> None:
    assert runner.invoke(app, ["stats", str(tmp_path / "nope")]).exit_code == 1


def test_doctor_fix_runs() -> None:
    result = runner.invoke(app, ["doctor", "--fix"])
    assert result.exit_code == 0
