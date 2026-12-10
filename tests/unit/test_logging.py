"""Structured JSON logging: build_logger + EventLogger bridge from the event bus."""

from __future__ import annotations

import json
from pathlib import Path

from reconmatrix.core.enums import PipelineStage, PluginStatus, ScanStatus
from reconmatrix.core.events import (
    EventBus,
    PluginFinished,
    PluginStarted,
    ScanFinished,
    ScanStarted,
)
from reconmatrix.infrastructure.logging.setup import EventLogger, build_logger


def _read_json_lines(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().strip().splitlines() if line]


def test_build_logger_writes_json_lines(tmp_path: Path) -> None:
    log_path = tmp_path / "logs" / "scan.log"
    logger, stream = build_logger(log_path)
    logger.info("hello", scan_id="s1", count=3)
    stream.close()

    entries = _read_json_lines(log_path)
    assert len(entries) == 1
    entry = entries[0]
    assert entry["event"] == "hello"
    assert entry["scan_id"] == "s1"
    assert entry["count"] == 3
    assert entry["level"] == "info"
    assert "timestamp" in entry


def test_event_logger_records_lifecycle(tmp_path: Path) -> None:
    log_path = tmp_path / "logs" / "scan.log"
    logger, stream = build_logger(log_path)
    bus = EventBus()
    EventLogger(logger).attach(bus)

    bus.publish(ScanStarted(scan_id="s1", target="example.com"))
    bus.publish(
        PluginStarted(scan_id="s1", stage=PipelineStage.SUBDOMAIN_ENUM, plugin_name="subfinder")
    )
    bus.publish(
        PluginFinished(
            scan_id="s1",
            stage=PipelineStage.SUBDOMAIN_ENUM,
            plugin_name="subfinder",
            status=PluginStatus.SUCCESS,
            items_collected=42,
        )
    )
    bus.publish(ScanFinished(scan_id="s1", status=ScanStatus.COMPLETED))
    stream.close()

    events = {e["event"]: e for e in _read_json_lines(log_path)}
    assert events["scan_started"]["target"] == "example.com"
    assert events["plugin_started"]["plugin"] == "subfinder"
    assert events["plugin_finished"]["items"] == 42
    assert events["plugin_finished"]["status"] == "success"
    assert events["scan_finished"]["status"] == "completed"


def test_failed_plugin_logged_at_warning(tmp_path: Path) -> None:
    log_path = tmp_path / "logs" / "scan.log"
    logger, stream = build_logger(log_path)
    bus = EventBus()
    EventLogger(logger).attach(bus)

    bus.publish(
        PluginFinished(
            scan_id="s1",
            stage=PipelineStage.SUBDOMAIN_ENUM,
            plugin_name="amass",
            status=PluginStatus.FAILED,
            error_message="boom",
        )
    )
    stream.close()

    entry = _read_json_lines(log_path)[0]
    assert entry["event"] == "plugin_finished"
    assert entry["level"] == "warning"
    assert entry["error"] == "boom"
