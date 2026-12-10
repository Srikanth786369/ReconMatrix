"""Domain events used to report pipeline/plugin progress to listeners (CLI, logs, metrics).

These are plain, immutable data objects plus a minimal synchronous pub/sub bus. No I/O
happens here — subscribers (Rich UI, structured logger, metrics writer) live in the
infrastructure/interface layers and decide what to do with an event.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field

from reconmatrix.core.enums import PipelineStage, PluginStatus, ScanStatus


def _utcnow() -> datetime:
    return datetime.now(UTC)


class Event(BaseModel):
    """Base class for all domain events."""

    occurred_at: datetime = Field(default_factory=_utcnow)


class ScanStarted(Event):
    scan_id: str
    target: str


class ScanFinished(Event):
    scan_id: str
    status: ScanStatus


class StageStarted(Event):
    scan_id: str
    stage: PipelineStage


class StageFinished(Event):
    scan_id: str
    stage: PipelineStage


class PluginStarted(Event):
    scan_id: str
    stage: PipelineStage
    plugin_name: str


class PluginFinished(Event):
    scan_id: str
    stage: PipelineStage
    plugin_name: str
    status: PluginStatus
    items_collected: int = 0
    error_message: str | None = None


class EventBus:
    """Minimal synchronous in-process pub/sub bus, keyed by event type."""

    def __init__(self) -> None:
        self._handlers: dict[type[Event], list[Callable[[Any], None]]] = defaultdict(list)

    def subscribe[E: Event](self, event_type: type[E], handler: Callable[[E], None]) -> None:
        self._handlers[event_type].append(handler)

    def publish(self, event: Event) -> None:
        for handler in self._handlers.get(type(event), []):
            handler(event)
