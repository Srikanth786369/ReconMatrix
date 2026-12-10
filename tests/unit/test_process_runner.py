"""Exercises the real ProcessRunner against real subprocesses — success, streaming,
retries, and timeout+process-group-kill (no orphans) all matter for this project's
reliability requirements, so these are deliberately not mocked.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

from reconmatrix.application.plugins.process_runner import ProcessRunner
from reconmatrix.application.plugins.result import Command


@pytest.mark.asyncio
async def test_run_streams_stdout_to_log_file(tmp_path: Path) -> None:
    runner = ProcessRunner()
    command = Command(plugin_name="echo_test", argv=["printf", "a\\nb\\nc\\n"])
    log_path = tmp_path / "echo.log"

    result = await runner.run(command, log_path, timeout_seconds=5, max_retries=0)

    assert result.succeeded
    assert result.exit_code == 0
    assert result.line_count == 3
    assert log_path.read_text() == "a\nb\nc\n"


@pytest.mark.asyncio
async def test_run_times_out_and_kills_process_group(tmp_path: Path) -> None:
    runner = ProcessRunner()
    command = Command(plugin_name="sleep_test", argv=["sleep", "5"])
    log_path = tmp_path / "sleep.log"

    result = await runner.run(command, log_path, timeout_seconds=1, max_retries=0)

    assert result.timed_out
    assert not result.succeeded
    assert not runner.active_pgids  # the process group must be reaped, not orphaned


@pytest.mark.asyncio
async def test_run_retries_on_nonzero_exit(tmp_path: Path) -> None:
    runner = ProcessRunner()
    command = Command(plugin_name="fail_test", argv=["false"])
    log_path = tmp_path / "fail.log"

    result = await runner.run(command, log_path, timeout_seconds=5, max_retries=2)

    assert result.exit_code != 0
    assert result.retries == 2  # exhausted all retries since "false" always fails


@pytest.mark.asyncio
async def test_run_feeds_stdin_data(tmp_path: Path) -> None:
    runner = ProcessRunner()
    command = Command(plugin_name="cat_test", argv=["cat"], stdin_data="hello\nworld\n")
    log_path = tmp_path / "cat.log"

    result = await runner.run(command, log_path, timeout_seconds=5, max_retries=0)

    assert result.succeeded
    assert log_path.read_text() == "hello\nworld\n"


@pytest.mark.asyncio
async def test_timeout_multiplier_shortens_effective_timeout(tmp_path: Path) -> None:
    # FAST mode's <1.0 multiplier scales a nominal 4s timeout down to ~1s, so a 3s sleep
    # trips it — proving the mode's timeout scaling reaches every subprocess centrally.
    runner = ProcessRunner(timeout_multiplier=0.25)
    command = Command(plugin_name="sleep_test", argv=["sleep", "3"])
    log_path = tmp_path / "sleep.log"

    result = await runner.run(command, log_path, timeout_seconds=4, max_retries=0)

    assert result.timed_out
    assert not runner.active_pgids  # still no orphaned process group


@pytest.mark.asyncio
async def test_default_multiplier_leaves_timeout_unchanged(tmp_path: Path) -> None:
    # NORMAL mode (default 1.0x) must not perturb timeouts: a 4s nominal timeout stays 4s,
    # so a short command completes normally.
    runner = ProcessRunner()  # default timeout_multiplier=1.0
    command = Command(plugin_name="quick", argv=["printf", "ok\\n"])
    log_path = tmp_path / "quick.log"

    result = await runner.run(command, log_path, timeout_seconds=4, max_retries=0)

    assert result.succeeded
    assert log_path.read_text() == "ok\n"


@pytest.mark.asyncio
async def test_already_reaped_process_is_not_a_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Fast tools (dig/whois failing quickly, tiny wrappers) can exit and be reaped by the
    # event loop's child watcher before the runner records the process group. That must
    # not surface as "[Errno 3] No such process" — force the race deterministically.
    real_exec = asyncio.create_subprocess_exec

    async def exec_then_reap(*args: Any, **kwargs: Any) -> asyncio.subprocess.Process:
        process = await real_exec(*args, **kwargs)
        await process.wait()
        return process

    monkeypatch.setattr(asyncio, "create_subprocess_exec", exec_then_reap)
    runner = ProcessRunner()
    command = Command(plugin_name="fast_test", argv=["printf", "x\\n"])
    log_path = tmp_path / "fast.log"

    result = await runner.run(command, log_path, timeout_seconds=5, max_retries=0)

    assert result.succeeded
    assert log_path.read_text() == "x\n"
    assert not runner.active_pgids
