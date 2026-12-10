"""Plugin contract for next-stage vulnerability scanners.

Mirrors the recon-side plugin lifecycle (``prepare → run → parse → report``) with one
new wrinkle: every scanner receives a :class:`ScopeGate` and *must* consult it before
making any network call. The default ``run`` helper streams subprocess stdout/stderr
into ``raw/<plugin>.log`` so the recon HTML report's Tool Output viewer picks up
next-stage logs with no extra wiring.
"""

from __future__ import annotations

import asyncio
import contextlib
import shutil
import time
from abc import ABC, abstractmethod
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from reconmatrix.application.services.rate_governor import RateGovernor
from reconmatrix.nextstage.db import NextStageDB
from reconmatrix.nextstage.findings import VulnFinding
from reconmatrix.nextstage.loader import ImportedRecon
from reconmatrix.nextstage.scope import ScopeGate
from reconmatrix.nextstage.workspace import NextStageWorkspace


@dataclass(slots=True)
class ScannerCommand:
    """Shell command the scanner wants the orchestrator to execute."""

    argv: list[str]
    stdin_data: str | None = None
    # Wall-clock cap for this run (seconds). The orchestrator kills the process when
    # it expires and the scanner's ``parse`` is still invoked on any partial output.
    timeout_seconds: int = 300
    # Env vars to inject. The orchestrator always starts from os.environ.copy()
    # and layers these on top.
    env: dict[str, str] = field(default_factory=dict)


@dataclass(slots=True)
class ScannerRaw:
    """Result of executing ``ScannerCommand``."""

    plugin_name: str
    log_path: Path
    exit_code: int
    duration_seconds: float
    line_count: int = 0
    timed_out: bool = False
    note: str | None = None

    @property
    def succeeded(self) -> bool:
        # Plenty of scanners (nuclei, nikto) exit non-zero when findings exist. Trust
        # the parsed output, not the exit code. Scanners override validate() to keep
        # this strict when they need to.
        return (self.exit_code == 0 or self.line_count > 0) and not self.timed_out


@dataclass(slots=True)
class NextStageContext:
    """Everything a scanner plugin needs for one next-stage run."""

    workspace: NextStageWorkspace
    db: NextStageDB
    imported: ImportedRecon
    scope: ScopeGate
    rate_governor: RateGovernor
    aggressive: bool = False


class VulnScanner(ABC):
    """Base class for every next-stage scanner."""

    name: str
    description: str = ""
    # When False, the scanner is Python-only. When set to a CLI name we check with
    # shutil.which() at ``doctor`` time; a missing binary skips the scanner cleanly.
    requires_binary: str | None = None
    # Default timeout — overridden per-command via ScannerCommand.
    timeout_seconds: int = 300
    # Order weight — higher runs later. Lets passive probes (CORS, open-redirect)
    # emit findings before heavy fuzzers (sqlmap) start, so the HTML report is already
    # useful if sqlmap is still running.
    weight: int = 10
    # When True, hitting the wall-clock cap is a *partial success*, not a failure: the
    # scanner streams findings as it works (dalfox/sqlmap/nuclei write results
    # incrementally), so a run killed at the cap still yields everything confirmed up to
    # that point. Only scanners whose output is useless unless the process exits cleanly
    # should leave this False.
    keep_partial_on_timeout: bool = False

    @abstractmethod
    def prepare(self, ctx: NextStageContext) -> ScannerCommand | None:
        """Return the command to run, or ``None`` to skip (nothing to do)."""

    async def run(self, command: ScannerCommand, ctx: NextStageContext) -> ScannerRaw:
        """Default: run the subprocess, stream to ``raw/<name>.log``, return summary."""
        log_path = ctx.workspace.raw_log_path(self.name)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        start = time.monotonic()
        env: dict[str, str] | None = None
        if command.env:
            import os

            env = os.environ.copy()
            env.update(command.env)
        line_count = 0
        timed_out = False
        exit_code = 1
        with log_path.open("wb") as log_fh:
            try:
                proc = await asyncio.create_subprocess_exec(
                    *command.argv,
                    stdin=asyncio.subprocess.PIPE if command.stdin_data else None,
                    stdout=log_fh,
                    stderr=log_fh,
                    env=env,
                )
                try:
                    stdin_bytes = command.stdin_data.encode() if command.stdin_data else None
                    await asyncio.wait_for(
                        proc.communicate(input=stdin_bytes),
                        timeout=command.timeout_seconds or self.timeout_seconds,
                    )
                    exit_code = proc.returncode or 0
                except TimeoutError:
                    timed_out = True
                    proc.kill()
                    with contextlib.suppress(TimeoutError):
                        await asyncio.wait_for(proc.wait(), timeout=5)
                    exit_code = proc.returncode or 124
            except FileNotFoundError as exc:
                log_fh.write(f"binary not found: {exc}\n".encode())
                exit_code = 127
        try:
            with log_path.open("rb") as log_fh:
                for _ in log_fh:
                    line_count += 1
        except OSError:
            pass
        return ScannerRaw(
            plugin_name=self.name,
            log_path=log_path,
            exit_code=exit_code,
            duration_seconds=time.monotonic() - start,
            line_count=line_count,
            timed_out=timed_out,
        )

    def validate(self, raw: ScannerRaw) -> bool:
        # A timed-out run is a partial success for streaming scanners — the orchestrator
        # still parses the log and records whatever was found, with a "timed out" note —
        # rather than discarding the work as a failure.
        if raw.timed_out:
            return self.keep_partial_on_timeout
        return raw.succeeded

    @abstractmethod
    def parse(self, raw: ScannerRaw, ctx: NextStageContext) -> Iterator[VulnFinding]:
        """Streaming parse of the raw log into :class:`VulnFinding` instances."""

    def report(
        self, parsed: Iterable[VulnFinding], ctx: NextStageContext
    ) -> int:
        """Persist findings to the next-stage DB. Returns the count inserted."""
        inserted = 0
        for finding in parsed:
            if ctx.db.add_finding(finding):
                inserted += 1
        return inserted

    def skip_reason(self, ctx: NextStageContext) -> str:
        """Human-readable reason why ``prepare`` returned ``None``."""
        return "no eligible targets"

    def available(self) -> tuple[bool, str]:
        """Doctor-time check: is this scanner runnable right now? Returns
        ``(ok, message)``."""
        if self.requires_binary and not shutil.which(self.requires_binary):
            return False, f"binary `{self.requires_binary}` not on PATH"
        return True, "ok"


def utcnow_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")
