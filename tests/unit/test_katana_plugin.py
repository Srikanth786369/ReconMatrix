"""Katana: mode-aware crawl depth/flags and partial-result retention on timeout."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from reconmatrix.application.plugins.result import RawOutput
from reconmatrix.core.enums import ScanMode
from reconmatrix.infrastructure.config.settings import Settings
from reconmatrix.plugins.urls.katana import KatanaPlugin


def _ctx(mode: ScanMode) -> SimpleNamespace:
    host = SimpleNamespace(url="https://app.example.com", is_live=True)
    return SimpleNamespace(
        repos=SimpleNamespace(hosts=SimpleNamespace(list_all=lambda: [host])),
        config=Settings(scan_mode=mode),
    )


def _depth(argv: list[str]) -> int:
    return int(argv[argv.index("-depth") + 1])


def test_fast_mode_is_shallow() -> None:
    command = KatanaPlugin().prepare(_ctx(ScanMode.FAST))
    assert command is not None
    assert _depth(command.argv) == 1
    assert "-js-crawl" not in command.argv


def test_normal_mode_depth_two() -> None:
    command = KatanaPlugin().prepare(_ctx(ScanMode.NORMAL))
    assert command is not None
    assert _depth(command.argv) == 2
    assert "-js-crawl" not in command.argv


def test_deep_mode_crawls_deeper_with_js_and_known_files() -> None:
    command = KatanaPlugin().prepare(_ctx(ScanMode.DEEP))
    assert command is not None
    assert _depth(command.argv) == 3
    assert "-js-crawl" in command.argv
    assert "-known-files" in command.argv


def test_partial_crawl_kept_on_timeout(tmp_path: Path) -> None:
    log = tmp_path / "katana.log"
    log.write_text("https://app.example.com/a\nhttps://app.example.com/b\n")
    raw = RawOutput("katana", log, exit_code=-1, duration_seconds=1.0, line_count=2, timed_out=True)
    plugin = KatanaPlugin()
    assert plugin.validate(raw) is True
    urls = {u.raw_url for u in plugin.parse(raw)}
    assert urls == {"https://app.example.com/a", "https://app.example.com/b"}


def test_timeout_with_no_urls_is_failure(tmp_path: Path) -> None:
    log = tmp_path / "katana.log"
    log.write_text("")
    raw = RawOutput("katana", log, exit_code=-1, duration_seconds=1.0, line_count=0, timed_out=True)
    assert KatanaPlugin().validate(raw) is False
