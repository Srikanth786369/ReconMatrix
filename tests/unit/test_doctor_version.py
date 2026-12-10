"""Tool version detection (item 4): per-tool flag map, no garbage banners, no mis-execution."""

from __future__ import annotations

import subprocess
from types import SimpleNamespace

import pytest

from reconmatrix.cli import doctor


def _fake_run(result_map: dict[tuple[str, ...], SimpleNamespace]):
    def _run(argv, **_kwargs):  # noqa: ANN001, ANN003
        key = tuple(argv)
        if key in result_map:
            return result_map[key]
        return SimpleNamespace(returncode=1, stdout="", stderr="")

    return _run


def test_empty_flag_tool_is_never_executed(monkeypatch: pytest.MonkeyPatch) -> None:
    # waybackurls has no version flag → must return None WITHOUT running the binary.
    called = False

    def _boom(*_a, **_k):  # noqa: ANN002, ANN003
        nonlocal called
        called = True
        raise AssertionError("should not execute a tool with no version flag")

    monkeypatch.setattr(subprocess, "run", _boom)
    assert doctor._tool_version("waybackurls") is None
    assert called is False


def test_usage_banner_is_not_reported_as_version(monkeypatch: pytest.MonkeyPatch) -> None:
    # A tool that prints a usage banner (no version token) → None, never the banner text.
    monkeypatch.setattr(
        subprocess,
        "run",
        _fake_run(
            {
                ("waymore", "--version"): SimpleNamespace(
                    returncode=0, stdout="usage: waymore [-h] [-i INPUT]", stderr=""
                )
            }
        ),
    )
    assert doctor._tool_version("waymore") is None


def test_version_token_extracted_from_stderr(monkeypatch: pytest.MonkeyPatch) -> None:
    # subfinder prints its version to stderr — it must still be picked up.
    monkeypatch.setattr(
        subprocess,
        "run",
        _fake_run(
            {
                ("subfinder", "-version"): SimpleNamespace(
                    returncode=0, stdout="", stderr="Current Version: v2.14.0"
                )
            }
        ),
    )
    assert doctor._tool_version("subfinder") == "v2.14.0"


def test_nonzero_exit_is_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        subprocess,
        "run",
        _fake_run(
            {
                ("nmap", "--version"): SimpleNamespace(
                    returncode=2, stdout="Nmap version 7.94", stderr=""
                )
            }
        ),
    )
    assert doctor._tool_version("nmap") is None


def test_flag_map_covers_all_known_tools() -> None:
    # Every curated tool either has an explicit flag list or uses the safe default —
    # nothing falls through to an unsupported flag guess.
    for binary, _display, _cat in doctor.KNOWN_TOOLS:
        flags = doctor.VERSION_FLAGS_BY_TOOL.get(binary, doctor._DEFAULT_VERSION_FLAGS)
        assert isinstance(flags, tuple)
