"""ScanConfig — declarative JSON/YAML scan configuration + feature→plugin toggle mapping,
and the `reconmatrix scan --config` CLI wiring."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

import reconmatrix.cli.commands.scan as scan_cmd
from reconmatrix.cli.app import app
from reconmatrix.core.enums import ScanMode, ScanStatus
from reconmatrix.infrastructure.config.scan_config import ScanConfig
from reconmatrix.infrastructure.config.settings import Settings

runner = CliRunner()


def test_from_mapping_defaults() -> None:
    config = ScanConfig.from_mapping({"target": "example.com"})
    assert config.target == "example.com"
    assert config.mode == ScanMode.NORMAL
    assert config.features.directory_bruteforce is True
    assert config.disabled_plugin_set() == set()  # all features on -> nothing disabled


def test_feature_toggles_map_to_disabled_plugins() -> None:
    config = ScanConfig.from_mapping(
        {
            "target": "example.com",
            "features": {"directory_bruteforce": False, "cloud_enumeration": False},
        }
    )
    disabled = config.disabled_plugin_set()
    assert "feroxbuster" in disabled
    assert "cloud-buckets" in disabled
    assert "cloud-ip-assets" in disabled


def test_screenshots_off_disables_ocr() -> None:
    config = ScanConfig.from_mapping({"target": "x.com", "features": {"screenshots": False}})
    disabled = config.disabled_plugin_set()
    assert "gowitness" in disabled
    assert "screenshot-ocr" in disabled


def test_json_roundtrip(tmp_path: Path) -> None:
    path = tmp_path / "scope.json"
    path.write_text(ScanConfig(target="example.com", mode=ScanMode.DEEP).to_json())
    loaded = ScanConfig.from_file(path)
    assert loaded.target == "example.com"
    assert loaded.mode == ScanMode.DEEP


def test_yaml_roundtrip(tmp_path: Path) -> None:
    path = tmp_path / "scope.yaml"
    config = ScanConfig(target="example.com", excluded=["cdn.example.com"], wpscan_enum=True)
    path.write_text(config.to_yaml())
    loaded = ScanConfig.from_file(path)
    assert loaded.target == "example.com"
    assert loaded.excluded == ["cdn.example.com"]
    assert loaded.wpscan_enum is True


def _capture(monkeypatch: pytest.MonkeyPatch) -> dict[str, object]:
    captured: dict[str, object] = {}

    async def fake_run_scan(
        target: str,
        settings: Settings,
        event_bus: object,
        resume_scan_id: str | None = None,
        force: bool = False,
        **kwargs: object,
    ) -> tuple[str, ScanStatus]:
        captured["settings"] = settings
        captured["target"] = target
        captured.update(kwargs)
        return "deadbeefdeadbeef", ScanStatus.COMPLETED

    monkeypatch.setattr(scan_cmd, "run_scan", fake_run_scan)
    return captured


def test_scan_with_config_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = ScanConfig(
        target="example.com",
        mode=ScanMode.DEEP,
        excluded=["cdn.example.com"],
        features={"directory_bruteforce": False, "historical_diff": False},  # type: ignore[arg-type]
    )
    path = tmp_path / "scope.yaml"
    path.write_text(config.to_yaml())

    captured = _capture(monkeypatch)
    result = runner.invoke(app, ["scan", "--config", str(path)])
    assert result.exit_code == 0, result.output

    settings = captured["settings"]
    assert isinstance(settings, Settings)
    assert captured["target"] == "example.com"
    assert settings.scan_mode == ScanMode.DEEP
    assert settings.enable_historical_diff is False
    assert captured["excluded_patterns"] == ["cdn.example.com"]
    assert "feroxbuster" in captured["disabled_plugins"]  # type: ignore[operator]


def test_cli_exclude_and_disable_flags(monkeypatch: pytest.MonkeyPatch) -> None:
    captured = _capture(monkeypatch)
    result = runner.invoke(
        app,
        ["scan", "example.com", "--exclude", "cdn.example.com", "--disable", "feroxbuster"],
    )
    assert result.exit_code == 0, result.output
    assert captured["excluded_patterns"] == ["cdn.example.com"]
    assert "feroxbuster" in captured["disabled_plugins"]  # type: ignore[operator]


def test_scan_requires_target_or_config(monkeypatch: pytest.MonkeyPatch) -> None:
    _capture(monkeypatch)
    result = runner.invoke(app, ["scan"])
    assert result.exit_code != 0  # no target and no --config
