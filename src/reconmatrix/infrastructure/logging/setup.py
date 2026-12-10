"""Structured JSON logging for a scan.

Writes one JSON object per line to ``<workspace>/logs/scan.log`` (the ``logs/`` directory
the workspace already provisions), fulfilling the architecture's "structured JSON logs in
logs/" promise. :class:`EventLogger` bridges the scan's :class:`~reconmatrix.core.events.EventBus`
to the logger so every stage/plugin lifecycle event is recorded without any plugin needing
to know about logging.

A per-scan logger is built with :func:`build_logger` rather than ``structlog.configure`` so
there is no process-global state — two scans (or two tests) never fight over configuration.
The stream is line-buffered so entries survive a crash mid-scan.
"""

from __future__ import annotations

from pathlib import Path
from typing import IO, Any

import structlog

from reconmatrix.core.events import (
    EventBus,
    PluginFinished,
    PluginStarted,
    ScanFinished,
    ScanStarted,
    StageFinished,
    StageStarted,
)


def build_logger(log_path: Path) -> tuple[Any, IO[str]]:
    """Build a self-contained JSON logger writing to ``log_path``.

    Returns ``(logger, stream)`` — the caller must close ``stream`` when the scan ends
    (see ``run_scan``). Uses ``structlog.wrap_logger`` (not the global ``configure``) so
    concurrent scans/tests stay isolated.
    """
    log_path.parent.mkdir(parents=True, exist_ok=True)
    stream = log_path.open("a", buffering=1, encoding="utf-8")  # line-buffered = crash-safe
    logger = structlog.wrap_logger(
        structlog.WriteLogger(file=stream),
        processors=[
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.processors.JSONRenderer(),
        ],
    )
    return logger, stream


class EventLogger:
    """Subscribes to a scan's event bus and records each event as a structured log line."""

    def __init__(self, logger: Any) -> None:
        self._log = logger

    def attach(self, event_bus: EventBus) -> None:
        event_bus.subscribe(ScanStarted, self._on_scan_started)
        event_bus.subscribe(ScanFinished, self._on_scan_finished)
        event_bus.subscribe(StageStarted, self._on_stage_started)
        event_bus.subscribe(StageFinished, self._on_stage_finished)
        event_bus.subscribe(PluginStarted, self._on_plugin_started)
        event_bus.subscribe(PluginFinished, self._on_plugin_finished)

    def _on_scan_started(self, event: ScanStarted) -> None:
        self._log.info("scan_started", scan_id=event.scan_id, target=event.target)

    def _on_scan_finished(self, event: ScanFinished) -> None:
        self._log.info("scan_finished", scan_id=event.scan_id, status=event.status.value)

    def _on_stage_started(self, event: StageStarted) -> None:
        self._log.info("stage_started", stage=event.stage.value)

    def _on_stage_finished(self, event: StageFinished) -> None:
        self._log.info("stage_finished", stage=event.stage.value)

    def _on_plugin_started(self, event: PluginStarted) -> None:
        self._log.info("plugin_started", plugin=event.plugin_name, stage=event.stage.value)

    def _on_plugin_finished(self, event: PluginFinished) -> None:
        failed = event.status.value in ("failed", "timed_out")
        level = self._log.warning if failed else self._log.info
        level(
            "plugin_finished",
            plugin=event.plugin_name,
            stage=event.stage.value,
            status=event.status.value,
            items=event.items_collected,
            error=event.error_message,
        )
