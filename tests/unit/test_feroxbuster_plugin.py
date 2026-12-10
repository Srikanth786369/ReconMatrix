"""Feroxbuster: adaptive-rate-limit/429 flags, random UA, config, and response parsing."""

from __future__ import annotations

from pathlib import Path

from reconmatrix.application.plugins.result import RawOutput
from reconmatrix.core.enums import ScanMode
from reconmatrix.infrastructure.config.settings import Settings
from reconmatrix.plugins.directories.feroxbuster import (
    _RECURSION_DEPTH,
    _USER_AGENTS,
    FeroxbusterPlugin,
    _build_ferox_argv,
)


def test_argv_enables_autotune_and_sets_random_ua() -> None:
    argv = _build_ferox_argv(
        "https://x",
        "/wl.txt",
        threads=20,
        depth=1,
        auto_tune=True,
        rate_limit=None,
        user_agent="UA",
    )
    assert "--auto-tune" in argv  # adaptive rate limiting / auto thread reduction on 429s
    assert argv[argv.index("-a") + 1] == "UA"
    assert argv[argv.index("-t") + 1] == "20"
    assert argv[argv.index("-d") + 1] == "1"
    assert argv[argv.index("-w") + 1] == "/wl.txt"
    assert "--rate-limit" not in argv


def test_argv_omits_autotune_when_disabled() -> None:
    argv = _build_ferox_argv("https://x", "/wl", 20, 1, False, None, "UA")
    assert "--auto-tune" not in argv


def test_argv_includes_rate_limit_when_configured() -> None:
    argv = _build_ferox_argv("https://x", "/wl", 20, 1, True, 50, "UA")
    assert argv[argv.index("--rate-limit") + 1] == "50"


def test_deep_mode_enables_recursion() -> None:
    assert _RECURSION_DEPTH[ScanMode.DEEP] > _RECURSION_DEPTH[ScanMode.NORMAL]
    assert _RECURSION_DEPTH[ScanMode.FAST] == 1


def test_user_agents_look_like_browsers() -> None:
    assert len(_USER_AGENTS) >= 3
    assert all(ua.startswith("Mozilla/") for ua in _USER_AGENTS)


def test_feroxbuster_config_defaults_preserve_behaviour() -> None:
    cfg = Settings().feroxbuster
    assert cfg.threads == 20
    assert cfg.max_hosts == 25
    assert cfg.auto_tune is True
    assert cfg.wordlist is None
    assert cfg.rate_limit is None


def test_parse_reads_response_json_only(tmp_path: Path) -> None:
    log = tmp_path / "ferox.log"
    log.write_text(
        '{"type":"response","url":"https://x/admin","status":200,"content_length":123}\n'
        '{"type":"statistics","requests":100}\n'  # non-response lines are ignored
    )
    raw = RawOutput("feroxbuster", log, exit_code=0, duration_seconds=0.1, line_count=2)
    entries = list(FeroxbusterPlugin().parse(raw))
    assert len(entries) == 1
    assert entries[0].url == "https://x/admin"
    assert entries[0].status_code == 200
    assert entries[0].content_length == 123


def test_parse_normalizes_directory_url(tmp_path: Path) -> None:
    # Redundant slashes + trailing slash collapse to the canonical form for dedup.
    log = tmp_path / "ferox.log"
    log.write_text('{"type":"response","url":"https://x//admin//","status":200}\n')
    raw = RawOutput("feroxbuster", log, exit_code=0, duration_seconds=0.1, line_count=1)
    entries = list(FeroxbusterPlugin().parse(raw))
    assert entries[0].url == "https://x/admin"


def test_timed_out_run_with_streamed_hits_is_kept(tmp_path: Path) -> None:
    # A host that hit its timeout still streamed real hits: they must be parsed, not
    # discarded; a truncated final line is skipped rather than failing the parse.
    log = tmp_path / "ferox.log"
    log.write_text(
        '{"type":"response","url":"https://x.com/admin","status":200}\n'
        '{"type":"response","url":"https://x.com/back'  # cut off mid-line by the timeout
    )
    plugin = FeroxbusterPlugin()
    partial = RawOutput("feroxbuster", log, -1, 180.0, line_count=1, timed_out=True)
    assert plugin.validate(partial)
    assert [d.url for d in plugin.parse(partial)] == ["https://x.com/admin"]
    # a timed-out run with nothing streamed is still a failure
    empty = RawOutput("feroxbuster", log, -1, 180.0, line_count=0, timed_out=True)
    assert not plugin.validate(empty)
