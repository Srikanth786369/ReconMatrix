"""ProgressTracker: state transitions, counts, percentage, and ETA from event-bus events."""

from __future__ import annotations

from reconmatrix.application.pipeline.progress import ProgressTracker
from reconmatrix.core.enums import PipelineStage, PluginStatus
from reconmatrix.core.events import EventBus, PluginFinished, PluginStarted


def _tracker() -> tuple[ProgressTracker, EventBus]:
    bus = EventBus()
    tracker = ProgressTracker(
        [
            ("subfinder", PipelineStage.SUBDOMAIN_ENUM),
            ("dnsx", PipelineStage.DNS_RESOLUTION),
        ]
    )
    tracker.attach(bus)
    return tracker, bus


def test_all_plugins_start_queued() -> None:
    tracker, _ = _tracker()
    snap = tracker.snapshot()
    assert snap.total == 2
    assert snap.queued == 2
    assert snap.completed == 0
    assert snap.percentage == 0.0
    assert all(row.status is PluginStatus.PENDING for row in snap.rows)


def test_started_moves_to_running() -> None:
    tracker, bus = _tracker()
    bus.publish(
        PluginStarted(scan_id="s", stage=PipelineStage.SUBDOMAIN_ENUM, plugin_name="subfinder")
    )
    snap = tracker.snapshot()
    assert snap.running == 1
    assert snap.queued == 1
    assert "subdomain_enum" in snap.running_stages


def test_finished_records_status_items_and_percentage() -> None:
    tracker, bus = _tracker()
    bus.publish(
        PluginStarted(scan_id="s", stage=PipelineStage.SUBDOMAIN_ENUM, plugin_name="subfinder")
    )
    bus.publish(
        PluginFinished(
            scan_id="s",
            stage=PipelineStage.SUBDOMAIN_ENUM,
            plugin_name="subfinder",
            status=PluginStatus.SUCCESS,
            items_collected=42,
        )
    )
    snap = tracker.snapshot()
    assert snap.completed == 1
    assert snap.succeeded == 1
    assert snap.percentage == 50.0
    row = next(r for r in snap.rows if r.name == "subfinder")
    assert row.items == 42
    assert row.status is PluginStatus.SUCCESS
    assert row.duration_seconds is not None


def test_failure_and_skip_counts() -> None:
    tracker, bus = _tracker()
    bus.publish(
        PluginFinished(
            scan_id="s", stage=PipelineStage.SUBDOMAIN_ENUM, plugin_name="subfinder",
            status=PluginStatus.FAILED, error_message="boom",
        )
    )
    bus.publish(
        PluginFinished(
            scan_id="s", stage=PipelineStage.DNS_RESOLUTION, plugin_name="dnsx",
            status=PluginStatus.SKIPPED,
        )
    )
    snap = tracker.snapshot()
    assert snap.failed == 1
    assert snap.skipped == 1
    assert snap.completed == 2
    assert snap.percentage == 100.0
    assert snap.eta_seconds is None  # nothing left to do


def test_eta_present_while_work_remains() -> None:
    tracker, bus = _tracker()
    bus.publish(
        PluginFinished(
            scan_id="s", stage=PipelineStage.SUBDOMAIN_ENUM, plugin_name="subfinder",
            status=PluginStatus.SUCCESS,
        )
    )
    snap = tracker.snapshot()
    # one of two done -> an ETA estimate exists for the remaining one
    assert snap.eta_seconds is not None
    assert snap.eta_seconds >= 0


def test_unknown_plugin_is_registered_lazily() -> None:
    tracker, bus = _tracker()
    bus.publish(
        PluginStarted(scan_id="s", stage=PipelineStage.WAF_DETECTION, plugin_name="mystery")
    )
    snap = tracker.snapshot()
    assert snap.total == 3
    assert any(r.name == "mystery" for r in snap.rows)
