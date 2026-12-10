"""CLI wiring tests for ``reconmatrix scan`` — that flags reach Settings correctly.

``run_scan`` is stubbed so these exercise only the CLI/argument layer (no real tools,
network, or DB), which is exactly the seam that previously had zero test coverage.
"""

from __future__ import annotations

from collections.abc import Callable

import pytest
from typer.testing import CliRunner

import reconmatrix.cli.commands.scan as scan_cmd
from reconmatrix.cli.app import app
from reconmatrix.core.enums import ScanMode, ScanStatus
from reconmatrix.infrastructure.config.settings import Settings

runner = CliRunner()


@pytest.fixture
def capture_settings(monkeypatch: pytest.MonkeyPatch) -> Callable[[], dict[str, object]]:
    """Patch run_scan to capture the Settings the CLI built, without running a scan."""

    def _install() -> dict[str, object]:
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
            captured["force"] = force
            captured.update(kwargs)
            return "deadbeefdeadbeef", ScanStatus.COMPLETED

        monkeypatch.setattr(scan_cmd, "run_scan", fake_run_scan)
        return captured

    return _install


def test_scan_mode_flag_sets_deep_mode(capture_settings) -> None:
    captured = capture_settings()
    result = runner.invoke(app, ["scan", "example.com", "--mode", "deep"])
    assert result.exit_code == 0, result.output
    settings = captured["settings"]
    assert isinstance(settings, Settings)
    assert settings.scan_mode == ScanMode.DEEP


def test_scan_defaults_to_normal_mode(capture_settings) -> None:
    captured = capture_settings()
    result = runner.invoke(app, ["scan", "example.com"])
    assert result.exit_code == 0, result.output
    settings = captured["settings"]
    assert isinstance(settings, Settings)
    assert settings.scan_mode == ScanMode.NORMAL


def test_scan_rejects_unknown_mode(capture_settings) -> None:
    capture_settings()
    result = runner.invoke(app, ["scan", "example.com", "--mode", "turbo"])
    assert result.exit_code != 0  # invalid enum choice is rejected by Typer


def test_scan_non_tty_runs_without_prompting(capture_settings) -> None:
    # CliRunner has no TTY → the scan must run straight away, never launch the wizard.
    captured = capture_settings()
    result = runner.invoke(app, ["scan", "example.com"])
    assert result.exit_code == 0, result.output
    assert captured["target"] == "example.com"


def test_wants_interactive_logic() -> None:
    # Skip-flags and config always force non-interactive; a plain call depends on the TTY.
    assert scan_cmd._wants_interactive(None, yes=True, non_interactive=False) is False
    assert scan_cmd._wants_interactive(None, yes=False, non_interactive=True) is False
    assert scan_cmd._wants_interactive("cfg.json", yes=False, non_interactive=False) is False


def test_scan_yes_flag_skips_wizard(capture_settings) -> None:
    # --yes must bypass the interactive wizard and run straight away.
    captured = capture_settings()
    result = runner.invoke(app, ["scan", "example.com", "--yes"])
    assert result.exit_code == 0, result.output
    assert captured["target"] == "example.com"


def test_scan_interactive_launches_scope_wizard(monkeypatch) -> None:
    # In a TTY with no skip-flags, scan launches the unified Scope Wizard, prefilling target.
    import reconmatrix.cli.commands.wizard as wizard_cmd

    seen: dict[str, object] = {}
    # Force the interactive branch reliably (Click swaps sys.stdin during invoke, so patch
    # the decision helper directly rather than isatty).
    monkeypatch.setattr(scan_cmd, "_wants_interactive", lambda *a, **k: True)
    monkeypatch.setattr(
        wizard_cmd, "run_scope_wizard", lambda target=None, **k: seen.update(target=target)
    )
    result = runner.invoke(app, ["scan", "example.com"])
    assert result.exit_code == 0, result.output
    assert seen["target"] == "example.com"


def test_scan_non_interactive_requires_target(capture_settings) -> None:
    capture_settings()
    result = runner.invoke(app, ["scan", "--non-interactive"])
    assert result.exit_code != 0  # no target + no config → BadParameter
