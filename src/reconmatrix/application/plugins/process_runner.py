"""Subprocess execution shared by every plugin's default ``run()``.

Design points driven by the architecture doc:
- Each subprocess gets its own process group (``start_new_session=True``) so a timeout
  or shutdown can kill the whole tree with ``os.killpg`` — no orphaned children.
- stdout/stderr are streamed line-by-line straight to a log file; the full output is
  never buffered in memory (some recon tools emit millions of lines).
- Retries only happen on a non-zero, non-timeout exit, with exponential backoff.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import signal
import time
from pathlib import Path

from reconmatrix.application.plugins.result import Command, RawOutput

_TERMINATE_GRACE_SECONDS = 5
_MAX_BACKOFF_SECONDS = 30


class ProcessRunner:
    """Executes Commands as subprocesses and tracks active process groups so they can
    all be killed together on Ctrl+C / shutdown.
    """

    def __init__(self, timeout_multiplier: float = 1.0) -> None:
        self._active_pgids: set[int] = set()
        # Scan-mode timeout scaling (FAST shortens, DEEP lengthens). Applied here, in the
        # one place every subprocess timeout flows through, so both the default run() and
        # every fan-out plugin honour the mode without per-plugin changes. Default 1.0
        # keeps historical behaviour byte-for-byte.
        self._timeout_multiplier = timeout_multiplier

    @property
    def active_pgids(self) -> frozenset[int]:
        return frozenset(self._active_pgids)

    async def run(
        self,
        command: Command,
        log_path: Path,
        timeout_seconds: int,
        max_retries: int = 0,
    ) -> RawOutput:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        timeout_seconds = max(1, round(timeout_seconds * self._timeout_multiplier))
        attempt = 0
        while True:
            start = time.monotonic()
            exit_code, line_count, timed_out = await self._run_once(
                command, log_path, timeout_seconds
            )
            duration = time.monotonic() - start
            if exit_code == 0 or timed_out or attempt >= max_retries:
                return RawOutput(
                    plugin_name=command.plugin_name,
                    log_path=log_path,
                    exit_code=exit_code,
                    duration_seconds=duration,
                    line_count=line_count,
                    retries=attempt,
                    timed_out=timed_out,
                )
            attempt += 1
            await asyncio.sleep(min(2**attempt, _MAX_BACKOFF_SECONDS))

    async def kill_all(self) -> None:
        """Kill every currently-active process group. Used on graceful shutdown."""
        for pgid in list(self._active_pgids):
            await self._kill_process_group(pgid)

    async def _run_once(
        self, command: Command, log_path: Path, timeout_seconds: int
    ) -> tuple[int, int, bool]:
        env = {**os.environ, **(command.env or {})}
        process = await asyncio.create_subprocess_exec(
            *command.argv,
            cwd=command.cwd,
            env=env,
            stdin=asyncio.subprocess.PIPE if command.stdin_data else None,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            start_new_session=True,
        )
        # start_new_session=True makes the child call setsid(), so its process-group id is
        # its pid. Don't ask the kernel via os.getpgid(): a fast-exiting tool may already
        # have been reaped by the event loop's child watcher, which raises ESRCH and would
        # wrongly fail the plugin.
        pgid = process.pid
        self._active_pgids.add(pgid)
        line_count = 0
        timed_out = False
        exit_code = -1
        try:
            with open(log_path, "wb") as log_file:
                if command.stdin_data is not None and process.stdin is not None:
                    process.stdin.write(command.stdin_data.encode())
                    await process.stdin.drain()
                    process.stdin.close()

                async def _pump() -> None:
                    nonlocal line_count
                    assert process.stdout is not None
                    async for line in process.stdout:
                        log_file.write(line)
                        line_count += 1

                try:
                    await asyncio.wait_for(_pump(), timeout=timeout_seconds)
                    exit_code = await asyncio.wait_for(process.wait(), timeout=5)
                except TimeoutError:
                    timed_out = True
                    await self._kill_process_group(pgid)
                except asyncio.CancelledError:
                    # Task cancellation (e.g. Ctrl+C shutdown) must still reap the
                    # child before propagating, or it becomes an orphan.
                    await self._kill_process_group(pgid)
                    raise
        finally:
            self._active_pgids.discard(pgid)
        return exit_code, line_count, timed_out

    async def _kill_process_group(self, pgid: int) -> None:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(pgid, signal.SIGTERM)
        await asyncio.sleep(_TERMINATE_GRACE_SECONDS)
        with contextlib.suppress(ProcessLookupError):
            os.killpg(pgid, signal.SIGKILL)
