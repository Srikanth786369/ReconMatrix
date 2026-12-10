"""SQLMap integration.

sqlmap is a per-URL tool — a single ``sqlmap -u`` call tests exactly one target —
so this plugin fans out one process per parameterised URL (bounded concurrency),
captures each run's log, and parses the per-target ``session.sqlite`` database that
sqlmap leaves in its output dir to decide if the URL came back injectable.

We cap the target list aggressively in NORMAL mode (sqlmap is slow) and let
AGGRESSIVE unlock the full parameter_urls bucket at risk/level 3/5. The rate
governor still throttles per host.
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import shutil
import time
from collections.abc import Iterable, Iterator
from urllib.parse import urlparse

from reconmatrix.application.services.injection_dedup import dedupe_by_injection_point
from reconmatrix.nextstage.findings import Severity, Validation, VulnFinding
from reconmatrix.nextstage.plugin_base import (
    NextStageContext,
    ScannerCommand,
    ScannerRaw,
    VulnScanner,
    utcnow_iso,
)

_SQLMAP_BINARY = "sqlmap"
# Per-URL cap. sqlmap confirms an injectable parameter early (we only need *detection*,
# not full exploitation/enumeration), so a few minutes per URL is plenty — the old 10-min
# cap let a single slow/hostile target stall the whole stage.
_PER_URL_TIMEOUT = 180  # seconds
_MAX_TARGETS_NORMAL = 25
_MAX_TARGETS_AGGRESSIVE = 200
_CONCURRENCY_NORMAL = 2
_CONCURRENCY_AGGRESSIVE = 4
# Match the sqlmap summary line that says the parameter is injectable.
_INJECTABLE_RE = re.compile(
    r"Parameter: (?P<param>[^ ]+) \((?P<method>[A-Z]+)\)[\s\S]*?Type: (?P<type>[^\n]+)",
)


class SqlMapScanner(VulnScanner):
    name = "sqlmap"
    description = "sqlmap — automated SQL injection discovery and exploitation"
    requires_binary = _SQLMAP_BINARY
    timeout_seconds = 1800  # overall wall-clock cap, now actually enforced in run()
    weight = 30
    keep_partial_on_timeout = True  # each confirmed target's log is kept on disk

    def prepare(self, ctx: NextStageContext) -> ScannerCommand | None:
        if not shutil.which(_SQLMAP_BINARY):
            return None
        # Collapse value-variations to one URL per injection point *before* capping, so
        # the (small) cap is spent on distinct parameters rather than ?id=1..?id=9999.
        pool = dedupe_by_injection_point([
            *ctx.imported.sqlmap_targets,
            *ctx.imported.parameter_urls,
        ])
        pool = ctx.scope.filter_urls(pool)
        if not pool:
            return None
        cap = _MAX_TARGETS_AGGRESSIVE if ctx.aggressive else _MAX_TARGETS_NORMAL
        pool = pool[:cap]
        # Stash the target list; we run sqlmap ourselves per-URL in run().
        return ScannerCommand(
            argv=["sqlmap-driver", str(len(pool))],
            stdin_data="\n".join(pool) + "\n",
            timeout_seconds=self.timeout_seconds,
        )

    def skip_reason(self, ctx: NextStageContext) -> str:
        return "no sqlmap binary or no in-scope parameterised URLs"

    async def run(self, command: ScannerCommand, ctx: NextStageContext) -> ScannerRaw:
        log_path = ctx.workspace.raw_log_path(self.name)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        start = time.monotonic()
        urls = [u for u in (command.stdin_data or "").splitlines() if u.strip()]
        concurrency = _CONCURRENCY_AGGRESSIVE if ctx.aggressive else _CONCURRENCY_NORMAL
        risk = 3 if ctx.aggressive else 1
        level = 5 if ctx.aggressive else 2

        out_base = ctx.workspace.raw_dir / "sqlmap-output"
        out_base.mkdir(parents=True, exist_ok=True)

        sem = asyncio.Semaphore(concurrency)
        results_lock = asyncio.Lock()
        line_count = 0
        active_procs: set[asyncio.subprocess.Process] = set()

        async def _one(url: str, idx: int) -> None:
            nonlocal line_count
            async with sem:
                host = urlparse(url).hostname or ""
                decision = ctx.rate_governor.decide(host)
                if decision.sleep_before:
                    await asyncio.sleep(min(decision.sleep_before, 5))
                sub_log = ctx.workspace.raw_log_path(f"{self.name}-{idx:04d}")
                out_dir = out_base / f"t{idx:04d}"
                out_dir.mkdir(parents=True, exist_ok=True)
                argv = [
                    _SQLMAP_BINARY,
                    "-u", url,
                    "--batch",
                    "--random-agent",
                    "--risk", str(risk),
                    "--level", str(level),
                    "--output-dir", str(out_dir),
                    "--disable-coloring",
                    "--timeout", "15",
                    "--retries", "1",
                    "--smart",
                ]
                if ctx.aggressive:
                    argv += ["--crawl=1", "--threads=5"]
                with sub_log.open("wb") as fh:
                    try:
                        proc = await asyncio.create_subprocess_exec(
                            *argv, stdout=fh, stderr=fh
                        )
                    except FileNotFoundError:
                        return
                    active_procs.add(proc)
                    try:
                        await asyncio.wait_for(proc.wait(), timeout=_PER_URL_TIMEOUT)
                    except TimeoutError:
                        proc.kill()
                        with contextlib.suppress(TimeoutError):
                            await asyncio.wait_for(proc.wait(), timeout=5)
                    except asyncio.CancelledError:
                        # Overall deadline hit — kill the child so it isn't orphaned.
                        proc.kill()
                        raise
                    finally:
                        active_procs.discard(proc)
                # Append per-target summary to the combined log.
                async with results_lock:
                    with log_path.open("a") as combined:
                        combined.write(f"=== {url} (log: {sub_log.name}) ===\n")
                        if sub_log.exists():
                            # Keep combined log bounded: last 200 lines per target.
                            lines = sub_log.read_text(errors="replace").splitlines()
                            for line in lines[-200:]:
                                combined.write(line + "\n")
                                line_count += 1
                            combined.write("\n")

        with log_path.open("w") as combined:
            combined.write(
                f"# sqlmap driver started at {utcnow_iso()}; "
                f"{len(urls)} targets, concurrency={concurrency}, "
                f"risk={risk}, level={level}\n"
            )
        # Enforce an overall wall-clock cap across every per-URL sqlmap run (sqlmap
        # overrides run(), so the base-class timeout doesn't apply). On the deadline we
        # kill in-flight sqlmap processes and keep whatever targets already finished —
        # each confirmed target's log is on disk, so parse() still reports them.
        timed_out = False
        deadline = command.timeout_seconds or self.timeout_seconds
        tasks = [asyncio.ensure_future(_one(u, i)) for i, u in enumerate(urls)]
        try:
            await asyncio.wait_for(asyncio.gather(*tasks), timeout=deadline)
        except TimeoutError:
            timed_out = True
            for proc in list(active_procs):
                with contextlib.suppress(ProcessLookupError):
                    proc.kill()
            await asyncio.gather(*tasks, return_exceptions=True)

        with log_path.open("a") as combined:
            tail = " (hit overall time cap — partial)" if timed_out else ""
            combined.write(f"# sqlmap driver finished at {utcnow_iso()}{tail}\n")

        return ScannerRaw(
            plugin_name=self.name,
            log_path=log_path,
            exit_code=0,
            duration_seconds=time.monotonic() - start,
            line_count=line_count,
            timed_out=timed_out,
        )

    def parse(self, raw: ScannerRaw, ctx: NextStageContext) -> Iterator[VulnFinding]:
        # We parse per-target sqlmap logs stored alongside the combined log.
        raw_dir = raw.log_path.parent
        prefix = f"{self.name}-"
        for sub_log in sorted(raw_dir.glob(f"{prefix}*.log")):
            try:
                text = sub_log.read_text(errors="replace")
            except OSError:
                continue
            # sqlmap prints the target URL near the top. Extract it so each finding
            # carries the actual URL under test.
            target_url = _extract_target_url(text)
            if not target_url or not ctx.scope.url_in_scope(target_url):
                continue
            # The "the back-end DBMS is X" / "Parameter: X" sections are the signal.
            if "Parameter:" not in text and "sqlmap identified" not in text:
                continue
            for match in _INJECTABLE_RE.finditer(text):
                param = match.group("param")
                method = match.group("method")
                itype = match.group("type").strip()
                dbms = _extract_dbms(text) or "unknown"
                yield VulnFinding(
                    scanner="sqlmap",
                    finding_type="sql_injection",
                    severity=Severity.HIGH,
                    url=target_url,
                    host=urlparse(target_url).hostname or "",
                    parameter=param,
                    title=f"SQL injection in `{param}` ({itype})",
                    description=(
                        f"sqlmap confirmed `{method}`-based SQL injection in parameter "
                        f"`{param}`. Back-end DBMS: {dbms}. Reproduce with the sqlmap "
                        f"command recorded in the per-target log."
                    ),
                    evidence=f"Parameter: {param} ({method})\nType: {itype}\nDBMS: {dbms}",
                    cwe="CWE-89",
                    validation=Validation.CONFIRMED,
                    extra={
                        "dbms": dbms,
                        "injection_type": itype,
                        "method": method,
                        "sqlmap_log": sub_log.name,
                    },
                )

    def report(self, parsed: Iterable[VulnFinding], ctx: NextStageContext) -> int:
        inserted = 0
        for finding in parsed:
            if ctx.db.add_finding(finding):
                inserted += 1
        return inserted


def _extract_target_url(text: str) -> str | None:
    m = re.search(r"testing URL '([^']+)'", text)
    if m:
        return m.group(1)
    m = re.search(r"-u \"([^\"]+)\"", text)
    if m:
        return m.group(1)
    m = re.search(r"https?://[^\s'\"]+", text)
    return m.group(0) if m else None


def _extract_dbms(text: str) -> str | None:
    m = re.search(r"the back-end DBMS is ([A-Za-z0-9 ._-]+)", text)
    return m.group(1).strip() if m else None
