"""Amass plugin: mode-aware command building, graceful self-timeout, and — most
importantly — that partial results are never discarded on a hard timeout.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from reconmatrix.application.plugins.result import RawOutput
from reconmatrix.core.domain.target import Target
from reconmatrix.core.enums import ScanMode
from reconmatrix.infrastructure.config.settings import Settings
from reconmatrix.plugins.subdomain.amass import AmassPlugin


def _ctx(mode: ScanMode) -> SimpleNamespace:
    # prepare() only touches ctx.target.scope and ctx.config, so a light stand-in is enough.
    return SimpleNamespace(
        target=Target.from_string("*.example.com"),
        config=Settings(scan_mode=mode),
    )


def _timed_out(path: Path, content: str, *, line_count: int) -> RawOutput:
    path.write_text(content)
    return RawOutput(
        plugin_name="amass",
        log_path=path,
        exit_code=-1,
        duration_seconds=1.0,
        line_count=line_count,
        timed_out=True,
    )


def test_normal_mode_is_passive() -> None:
    command = AmassPlugin().prepare(_ctx(ScanMode.NORMAL))
    assert command is not None
    assert "-passive" in command.argv
    assert "-active" not in command.argv
    assert "-brute" not in command.argv


def test_fast_mode_is_passive() -> None:
    command = AmassPlugin().prepare(_ctx(ScanMode.FAST))
    assert command is not None
    assert "-passive" in command.argv


def test_deep_mode_enables_active_and_brute() -> None:
    command = AmassPlugin().prepare(_ctx(ScanMode.DEEP))
    assert command is not None
    assert "-active" in command.argv
    assert "-brute" in command.argv
    assert "-passive" not in command.argv


def test_prepare_sets_graceful_self_timeout() -> None:
    command = AmassPlugin().prepare(_ctx(ScanMode.NORMAL))
    assert command is not None
    assert "-timeout" in command.argv
    minutes = int(command.argv[command.argv.index("-timeout") + 1])
    # 300s base, 30s grace -> 4 minutes, strictly less than the 5-minute hard budget.
    assert minutes == 4


def test_deep_mode_gets_a_longer_self_timeout() -> None:
    normal = AmassPlugin().prepare(_ctx(ScanMode.NORMAL))
    deep = AmassPlugin().prepare(_ctx(ScanMode.DEEP))
    assert normal is not None and deep is not None
    normal_min = int(normal.argv[normal.argv.index("-timeout") + 1])
    deep_min = int(deep.argv[deep.argv.index("-timeout") + 1])
    assert deep_min > normal_min  # DEEP's 3x multiplier buys a much longer budget


def test_partial_results_kept_on_timeout(tmp_path: Path) -> None:
    raw = _timed_out(tmp_path / "amass.log", "api.example.com\ndev.example.com\n", line_count=2)
    plugin = AmassPlugin()
    # A timeout that produced findings is validated as a usable success...
    assert plugin.validate(raw) is True
    # ...and parse keeps those findings rather than discarding them.
    names = {s.name for s in plugin.parse(raw)}
    assert names == {"api.example.com", "dev.example.com"}


def test_timeout_with_no_results_is_a_failure(tmp_path: Path) -> None:
    raw = _timed_out(tmp_path / "amass.log", "", line_count=0)
    # Nothing found and out of time: fail so --resume retries it.
    assert AmassPlugin().validate(raw) is False


def test_clean_success_validates(tmp_path: Path) -> None:
    path = tmp_path / "amass.log"
    path.write_text("api.example.com\n")
    raw = RawOutput("amass", path, exit_code=0, duration_seconds=1.0, line_count=1)
    assert AmassPlugin().validate(raw) is True
