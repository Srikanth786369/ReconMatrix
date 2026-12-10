"""Scan progress tracking — a pure, UI-agnostic model of how far a scan has got.

Subscribes to the scan's :class:`~reconmatrix.core.events.EventBus` and maintains per-plugin
state and timing, exposing an immutable :class:`ProgressSnapshot` (counts, percentage,
elapsed, ETA, running stages, per-plugin rows). The Rich CLI renders from this; keeping the
logic here (no Rich imports) makes it unit-testable and reusable by any front end.
"""

from __future__ import annotations

import time
from dataclasses import dataclass

from reconmatrix.core.enums import PipelineStage, PluginStatus
from reconmatrix.core.events import EventBus, PluginFinished, PluginStarted

# Statuses that mean the plugin is finished (won't run again this scan).
_TERMINAL = frozenset(
    {
        PluginStatus.SUCCESS,
        PluginStatus.FAILED,
        PluginStatus.TIMED_OUT,
        PluginStatus.SKIPPED,
        PluginStatus.CANCELLED,
    }
)
_FAILED = frozenset({PluginStatus.FAILED, PluginStatus.TIMED_OUT, PluginStatus.CANCELLED})


@dataclass(slots=True)
class _PluginState:
    name: str
    stage: PipelineStage
    status: PluginStatus = PluginStatus.PENDING
    items: int = 0
    message: str = ""
    started_at: float | None = None
    finished_at: float | None = None

    def duration_seconds(self, now: float) -> float | None:
        if self.started_at is None:
            return None
        end = self.finished_at if self.finished_at is not None else now
        return max(0.0, end - self.started_at)


@dataclass(slots=True, frozen=True)
class PluginRow:
    name: str
    stage: str
    status: PluginStatus
    items: int
    message: str
    duration_seconds: float | None


@dataclass(slots=True, frozen=True)
class ProgressSnapshot:
    rows: list[PluginRow]
    total: int
    completed: int
    running: int
    queued: int
    succeeded: int
    failed: int
    skipped: int
    percentage: float
    elapsed_seconds: float
    eta_seconds: float | None
    running_stages: list[str]


class ProgressTracker:
    """Tracks per-plugin progress from event-bus events for one scan."""

    def __init__(self, plugins: list[tuple[str, PipelineStage]]) -> None:
        self._states: dict[str, _PluginState] = {
            name: _PluginState(name=name, stage=stage) for name, stage in plugins
        }
        self._started_monotonic = time.monotonic()

    def attach(self, event_bus: EventBus) -> None:
        event_bus.subscribe(PluginStarted, self._on_started)
        event_bus.subscribe(PluginFinished, self._on_finished)

    def _on_started(self, event: PluginStarted) -> None:
        state = self._states.get(event.plugin_name)
        if state is None:  # a plugin the tracker wasn't told about — register it lazily
            state = _PluginState(name=event.plugin_name, stage=event.stage)
            self._states[event.plugin_name] = state
        state.status = PluginStatus.RUNNING
        state.started_at = time.monotonic()

    def _on_finished(self, event: PluginFinished) -> None:
        state = self._states.get(event.plugin_name)
        if state is None:
            state = _PluginState(name=event.plugin_name, stage=event.stage)
            self._states[event.plugin_name] = state
        state.status = event.status
        state.items = event.items_collected
        state.message = event.error_message or ""
        state.finished_at = time.monotonic()

    def snapshot(self) -> ProgressSnapshot:
        now = time.monotonic()
        rows: list[PluginRow] = []
        completed = running = queued = succeeded = failed = skipped = 0
        running_stages: list[str] = []

        for state in self._states.values():
            rows.append(
                PluginRow(
                    name=state.name,
                    stage=state.stage.value,
                    status=state.status,
                    items=state.items,
                    message=state.message,
                    duration_seconds=state.duration_seconds(now),
                )
            )
            if state.status in _TERMINAL:
                completed += 1
                if state.status is PluginStatus.SUCCESS:
                    succeeded += 1
                elif state.status is PluginStatus.SKIPPED:
                    skipped += 1
                elif state.status in _FAILED:
                    failed += 1
            elif state.status is PluginStatus.RUNNING:
                running += 1
                if state.stage.value not in running_stages:
                    running_stages.append(state.stage.value)
            else:
                queued += 1

        total = len(self._states)
        elapsed = now - self._started_monotonic
        percentage = 100.0 * completed / total if total else 100.0
        eta: float | None = None
        if 0 < completed < total and elapsed > 0:
            eta = elapsed / completed * (total - completed)

        return ProgressSnapshot(
            rows=rows,
            total=total,
            completed=completed,
            running=running,
            queued=queued,
            succeeded=succeeded,
            failed=failed,
            skipped=skipped,
            percentage=percentage,
            elapsed_seconds=elapsed,
            eta_seconds=eta,
            running_stages=running_stages,
        )
