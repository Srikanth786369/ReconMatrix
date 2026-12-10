"""Runs registered next-stage scanners against an :class:`ImportedRecon` with a shared
rate governor + per-scanner concurrency cap. Passive/built-in probes run first; heavy
subprocess scanners (sqlmap, nuclei, dalfox) run after so the vuln DB and the HTML
report already carry findings even if a long-running fuzzer is still working.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable, Iterable

from reconmatrix.application.services.rate_governor import RateGovernor
from reconmatrix.nextstage.db import NextStageDB
from reconmatrix.nextstage.loader import ImportedRecon
from reconmatrix.nextstage.plugin_base import (
    NextStageContext,
    ScannerRaw,
    VulnScanner,
    utcnow_iso,
)
from reconmatrix.nextstage.scope import ScopeGate
from reconmatrix.nextstage.workspace import NextStageWorkspace

ProgressFn = Callable[[str, str, int, str | None], None]
"""Progress callback: ``(scanner, status, findings, note_or_err)``."""


async def _run_scanner(
    scanner: VulnScanner,
    ctx: NextStageContext,
    on_progress: ProgressFn | None,
) -> tuple[str, str, int]:
    """Run one scanner end-to-end. Never raises — orchestration should keep going."""
    name = scanner.name
    started = utcnow_iso()
    t_start = time.monotonic()
    try:
        command = scanner.prepare(ctx)
    except Exception as exc:  # defensive: a prepare bug shouldn't tank the run
        run_id = ctx.db.start_run(name, started, 0)
        ctx.db.finish_run(
            run_id,
            status="failed",
            finished_at=utcnow_iso(),
            duration_sec=time.monotonic() - t_start,
            findings=0,
            error_message=f"prepare raised: {exc!r}",
        )
        if on_progress:
            on_progress(name, "failed", 0, str(exc))
        return name, "failed", 0

    if command is None:
        reason = scanner.skip_reason(ctx)
        run_id = ctx.db.start_run(name, started, 0)
        ctx.db.finish_run(
            run_id,
            status="skipped",
            finished_at=utcnow_iso(),
            duration_sec=time.monotonic() - t_start,
            findings=0,
            note=reason,
        )
        if on_progress:
            on_progress(name, "skipped", 0, reason)
        return name, "skipped", 0

    target_count = (
        len(command.argv) if command.stdin_data is None else command.stdin_data.count("\n")
    )
    run_id = ctx.db.start_run(name, started, target_count)
    error: str | None = None
    note: str | None = None
    findings = 0
    status = "success"
    raw: ScannerRaw | None = None
    try:
        raw = await scanner.run(command, ctx)
        if not scanner.validate(raw):
            status = "failed"
            error = f"validate() rejected run (exit={raw.exit_code}, timed_out={raw.timed_out})"
        else:
            findings = scanner.report(scanner.parse(raw, ctx), ctx)
            if raw.timed_out:
                status = "success"
                note = "timed out but partial output preserved"
            if raw.note:
                note = (note + "; " + raw.note) if note else raw.note
    except Exception as exc:
        status = "failed"
        error = f"run/parse/report raised: {exc!r}"

    ctx.db.finish_run(
        run_id,
        status=status,
        finished_at=utcnow_iso(),
        duration_sec=time.monotonic() - t_start,
        findings=findings,
        error_message=error,
        note=note,
    )
    if on_progress:
        on_progress(name, status, findings, error or note)
    return name, status, findings


async def run_scanners(
    scanners: Iterable[VulnScanner],
    workspace: NextStageWorkspace,
    imported: ImportedRecon,
    *,
    aggressive: bool = False,
    concurrency: int = 3,
    rate_governor: RateGovernor | None = None,
    on_progress: ProgressFn | None = None,
) -> dict[str, tuple[str, int]]:
    """Run every scanner. Honours ``concurrency`` as a semaphore and sorts by weight so
    lightweight passive checks finish first.
    """
    db = NextStageDB(workspace.db_path)
    try:
        scope = ScopeGate(imported.scope)
        rg = rate_governor or RateGovernor(default_rps=5.0)
        ctx = NextStageContext(
            workspace=workspace,
            db=db,
            imported=imported,
            scope=scope,
            rate_governor=rg,
            aggressive=aggressive,
        )
        db.set_meta("target", imported.target)
        db.set_meta("scan_id", imported.scan_id)
        db.set_meta("aggressive", "1" if aggressive else "0")
        db.set_meta("started_at", utcnow_iso())

        ordered = sorted(scanners, key=lambda s: s.weight)
        sem = asyncio.Semaphore(max(1, concurrency))

        async def _bounded(scanner: VulnScanner) -> tuple[str, str, int]:
            async with sem:
                return await _run_scanner(scanner, ctx, on_progress)

        results = await asyncio.gather(
            *[_bounded(s) for s in ordered], return_exceptions=False
        )
        db.set_meta("finished_at", utcnow_iso())
        return {name: (status, findings) for (name, status, findings) in results}
    finally:
        db.close()
