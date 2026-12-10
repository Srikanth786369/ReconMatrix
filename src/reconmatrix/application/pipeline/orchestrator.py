"""The PipelineEngine — the sole authority over which plugins run, in what order, and
with what concurrency. Plugins never call each other; they only read data from
``ctx.repos`` that earlier stages wrote.

Execution proceeds in dependency "waves": all stages whose dependencies are satisfied
run concurrently, then the next wave starts. A stage with no registered plugins is a
free no-op, so today's vertical slice (subdomain enum -> DNS resolution -> live hosts)
and tomorrow's full plugin set share the same orchestrator unchanged.
"""

from __future__ import annotations

import asyncio
import contextlib
import shutil
from datetime import UTC, datetime
from typing import Any

from reconmatrix.application.pipeline.scheduler import Scheduler
from reconmatrix.application.pipeline.stage import STAGE_DEPENDENCIES
from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.registry import PluginRegistry
from reconmatrix.application.plugins.result import PluginRunSummary
from reconmatrix.core.enums import PipelineStage, PluginStatus
from reconmatrix.core.events import PluginFinished, PluginStarted, StageFinished, StageStarted


class PipelineEngine:
    def __init__(self, registry: PluginRegistry, scheduler: Scheduler) -> None:
        self._registry = registry
        self._scheduler = scheduler

    async def run(self, ctx: ScanContext, force: bool = False) -> None:
        # Per-stage readiness: every stage gets its own task that waits only on *its* own
        # dependency stages, then runs. This is strictly more parallel than the old
        # wave-by-wave model, where a stage whose dependencies had already finished still
        # had to wait for unrelated sibling stages in the same wave (e.g. DNS resolution
        # waiting on a slow WHOIS lookup that it doesn't depend on).
        done: dict[PipelineStage, asyncio.Event] = {
            stage: asyncio.Event() for stage in STAGE_DEPENDENCIES
        }

        async def run_when_ready(stage: PipelineStage) -> None:
            for dependency in STAGE_DEPENDENCIES[stage]:
                await done[dependency].wait()
            try:
                await self._run_stage(stage, ctx, force)
            finally:
                # Signal dependents even if this stage raised, so the pipeline can't hang;
                # _run_stage already isolates per-plugin failures, so this is belt-and-braces.
                done[stage].set()

        await asyncio.gather(*(run_when_ready(stage) for stage in STAGE_DEPENDENCIES))

    async def _run_stage(self, stage: PipelineStage, ctx: ScanContext, force: bool) -> None:
        plugins = self._registry.plugins_for(stage)
        if not plugins:
            return
        ctx.event_bus.publish(StageStarted(scan_id=ctx.scan_id, stage=stage))
        await asyncio.gather(*(self._run_plugin(plugin, ctx, force) for plugin in plugins))
        ctx.event_bus.publish(StageFinished(scan_id=ctx.scan_id, stage=stage))

    async def _run_plugin(self, plugin: Plugin[Any], ctx: ScanContext, force: bool) -> None:
        if not force and ctx.repos.checkpoints.is_done(plugin.stage, plugin.name):
            # Already completed in a prior run (resume). Emit a Finished event so progress
            # trackers/UIs count it as done rather than leaving it stuck as "queued".
            ctx.event_bus.publish(
                PluginFinished(
                    scan_id=ctx.scan_id,
                    stage=plugin.stage,
                    plugin_name=plugin.name,
                    status=PluginStatus.SUCCESS,
                    items_collected=0,
                    error_message="resumed (already complete)",
                )
            )
            return

        if plugin.requires_binary and shutil.which(plugin.requires_binary) is None:
            self._finish(
                ctx,
                plugin,
                PluginStatus.SKIPPED,
                started_at=datetime.now(UTC),
                error=f"binary not found on $PATH: {plugin.requires_binary}",
            )
            return

        ctx.event_bus.publish(
            PluginStarted(scan_id=ctx.scan_id, stage=plugin.stage, plugin_name=plugin.name)
        )
        started_at = datetime.now(UTC)
        async with self._scheduler.slot(plugin.weight):
            try:
                command = plugin.prepare(ctx)
                if command is None:
                    self._finish(
                        ctx,
                        plugin,
                        PluginStatus.SKIPPED,
                        started_at=started_at,
                        error=plugin.skip_reason(ctx),
                    )
                    return

                raw = await plugin.run(command, ctx)
                if not plugin.validate(raw):
                    if raw.timed_out:
                        status = PluginStatus.TIMED_OUT
                        error = f"timed out after {plugin.timeout_seconds}s"
                    elif not raw.succeeded:
                        status = PluginStatus.FAILED
                        error = f"exited with code {raw.exit_code} (see raw/{plugin.name}.log)"
                    else:
                        # validate() rejected an otherwise-clean run: the exit code was 0
                        # but the plugin judged the output untrustworthy.
                        status = PluginStatus.FAILED
                        error = f"output failed validation (see raw/{plugin.name}.log)"
                    self._finish(
                        ctx,
                        plugin,
                        status,
                        started_at=started_at,
                        error=error,
                        exit_code=raw.exit_code,
                    )
                    return

                parsed = plugin.parse(raw)
                # Deliberately NOT run via asyncio.to_thread: report() writes through
                # ctx.repos, all of which share one SQLAlchemy Session for the scan.
                # Sibling plugins in the same stage run concurrently (see run()
                # above), and a Session is not safe to touch from more than one OS
                # thread at once — offloading this to a thread pool let two plugins'
                # writes interleave and corrupt session state (observed as a
                # SQLAlchemy flush warning under real concurrent tool output). Since
                # SQLite writes are fast, running report() inline costs negligible
                # event-loop time and keeps every DB write on the single thread that
                # owns the session.
                items = plugin.report(parsed, ctx)
                # A run that was accepted despite timing out is a *partial* success: record
                # that it was cut short (with any plugin hint) so the summary is honest and
                # one slow tool's partial haul is visibly kept, not silently dropped.
                note = raw.note
                if raw.timed_out:
                    partial = (
                        f"partial result: timed out, kept {items} item(s) from streamed output"
                    )
                    hint = plugin.timeout_hint()
                    note = f"{partial} — {hint}" if hint else partial
                self._finish(
                    ctx,
                    plugin,
                    PluginStatus.SUCCESS,
                    started_at=started_at,
                    items=items,
                    exit_code=raw.exit_code,
                    error=note,
                )
            except Exception as exc:  # noqa: BLE001 - one plugin's failure must not sink the scan
                ctx.repos.rollback()
                self._finish(
                    ctx, plugin, PluginStatus.FAILED, started_at=started_at, error=str(exc)
                )
            finally:
                # cleanup() always runs — success, failure, or cancellation — so a plugin
                # never leaks temp files/handles on a partial scan. A broken cleanup must
                # not sink an otherwise-finished plugin, so its exceptions are suppressed.
                with contextlib.suppress(Exception):
                    plugin.cleanup(ctx)

    def _finish(
        self,
        ctx: ScanContext,
        plugin: Plugin[Any],
        status: PluginStatus,
        started_at: datetime,
        items: int = 0,
        error: str | None = None,
        exit_code: int | None = None,
    ) -> None:
        finished_at = datetime.now(UTC)
        summary = PluginRunSummary(
            plugin_name=plugin.name,
            stage=plugin.stage.value,
            status=status.value,
            items_collected=items,
            error_message=error,
            exit_code=exit_code,
            duration_seconds=(finished_at - started_at).total_seconds(),
        )
        ctx.repos.plugin_runs.record(summary, started_at, finished_at)
        ctx.repos.checkpoints.mark(plugin.stage, plugin.name, status)
        ctx.repos.commit()
        ctx.event_bus.publish(
            PluginFinished(
                scan_id=ctx.scan_id,
                stage=plugin.stage,
                plugin_name=plugin.name,
                status=status,
                items_collected=items,
                error_message=error,
            )
        )
