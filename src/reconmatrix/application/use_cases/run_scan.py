"""Top-level use case: run one scan end to end.

Wires target parsing, workspace/DB setup, plugin registry, and the pipeline engine
together, and owns graceful-shutdown semantics: SIGINT stops the engine, kills any
in-flight subprocess groups, rolls back the open transaction, and marks the scan
cancelled instead of leaving a half-written DB.
"""

from __future__ import annotations

import asyncio
import signal
import uuid
from contextlib import suppress

from reconmatrix.application.pipeline.orchestrator import PipelineEngine
from reconmatrix.application.pipeline.scheduler import Scheduler
from reconmatrix.application.plugins.base import ScanContext
from reconmatrix.application.plugins.process_runner import ProcessRunner
from reconmatrix.application.plugins.state import PluginState
from reconmatrix.application.services.scope_matcher import ScopeMatcher
from reconmatrix.bootstrap import build_default_registry
from reconmatrix.core.domain.target import Target
from reconmatrix.core.enums import ScanStatus
from reconmatrix.core.events import EventBus
from reconmatrix.infrastructure.config.settings import Settings
from reconmatrix.infrastructure.logging.setup import EventLogger, build_logger
from reconmatrix.infrastructure.persistence.db import create_session_factory
from reconmatrix.infrastructure.persistence.repositories.bundle import RepositoryBundle
from reconmatrix.infrastructure.workspace.exporters import WorkspaceExporter
from reconmatrix.infrastructure.workspace.workspace import Workspace
from reconmatrix.reporting.generator import ReportGenerator


async def run_scan(
    target_input: str,
    settings: Settings,
    event_bus: EventBus,
    resume_scan_id: str | None = None,
    force: bool = False,
    *,
    excluded_patterns: list[str] | None = None,
    disabled_plugins: set[str] | None = None,
    prebuilt_target: Target | None = None,
) -> tuple[str, ScanStatus]:
    """Run a scan for ``target_input`` and return its (scan_id, final status).

    ``excluded_patterns`` narrows scope (glob host patterns never scanned);
    ``disabled_plugins`` overrides the persisted plugin-enable state for this run only.
    Both default to the historical behaviour (no exclusions, persisted disable set).
    ``prebuilt_target`` lets a caller pass a ready :class:`Target` (e.g. a multi-entry
    IP/CIDR unit from the multi-target planner); otherwise it is parsed from ``target_input``.
    """
    target = prebuilt_target or Target.from_string(target_input, excluded_patterns)
    scan_id = resume_scan_id or uuid.uuid4().hex

    workspace = Workspace.create(settings.workspace_base_dir, target_input, scan_id)
    session_factory = create_session_factory(workspace.db_path)
    session = session_factory()
    repos = RepositoryBundle.create(session, scan_id)
    repos.urls.set_scope_filter(ScopeMatcher(target.scope).is_in_scope)

    if not repos.scan.exists(scan_id):
        repos.scan.create(scan_id, target, config_snapshot=settings.model_dump(mode="json"))
        repos.commit()

    # Structured JSON logging to <workspace>/logs/scan.log, fed by the event bus.
    logger, log_stream = build_logger(workspace.logs_dir / "scan.log")
    EventLogger(logger).attach(event_bus)
    logger.info("scan_started", scan_id=scan_id, target=target_input, mode=settings.scan_mode.value)

    profile = settings.mode_profile
    process_runner = ProcessRunner(timeout_multiplier=profile.timeout_multiplier)
    ctx = ScanContext(
        scan_id=scan_id,
        target=target,
        workspace=workspace,
        config=settings,
        repos=repos,
        process_runner=process_runner,
        event_bus=event_bus,
    )

    disabled = PluginState.load().disabled if disabled_plugins is None else disabled_plugins
    scheduler = Scheduler(profile.max_concurrent_processes)
    engine = PipelineEngine(build_default_registry(disabled), scheduler)

    shutdown_requested = asyncio.Event()
    loop = asyncio.get_running_loop()
    with suppress(NotImplementedError):
        loop.add_signal_handler(signal.SIGINT, shutdown_requested.set)

    engine_task = asyncio.ensure_future(engine.run(ctx, force=force))
    shutdown_task = asyncio.ensure_future(shutdown_requested.wait())
    try:
        done, _ = await asyncio.wait(
            {engine_task, shutdown_task}, return_when=asyncio.FIRST_COMPLETED
        )
        if shutdown_task in done and not engine_task.done():
            engine_task.cancel()
            with suppress(asyncio.CancelledError):
                await engine_task
            await process_runner.kill_all()
            repos.rollback()
            repos.scan.mark_status(scan_id, ScanStatus.CANCELLED)
            repos.commit()
            logger.warning("scan_finished", scan_id=scan_id, status=ScanStatus.CANCELLED.value)
            return scan_id, ScanStatus.CANCELLED

        shutdown_task.cancel()
        with suppress(asyncio.CancelledError):
            await shutdown_task
        await engine_task  # re-raise any exception from the engine
    except Exception as exc:
        repos.rollback()
        repos.scan.mark_status(scan_id, ScanStatus.FAILED)
        repos.commit()
        logger.error("scan_failed", scan_id=scan_id, error=str(exc))
        raise
    else:
        repos.scan.mark_status(scan_id, ScanStatus.COMPLETED)
        repos.commit()
        logger.info("scan_finished", scan_id=scan_id, status=ScanStatus.COMPLETED.value)
    finally:
        if repos.urls.rejected_hosts:
            logger.info(
                "out_of_scope_urls_dropped",
                count=sum(repos.urls.rejected_hosts.values()),
                top_hosts=dict(repos.urls.rejected_hosts.most_common(10)),
            )
        WorkspaceExporter(workspace, repos).export_all()
        ReportGenerator(workspace, repos, scan_id).generate_all(
            historical_diff=settings.enable_historical_diff
        )
        logger.info("report_generated", scan_id=scan_id, reports_dir=str(workspace.reports_dir))
        session.close()
        log_stream.close()

    return scan_id, ScanStatus.COMPLETED
