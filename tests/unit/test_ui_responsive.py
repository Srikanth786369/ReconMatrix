"""The live-scan UI is width-responsive: it drops low-priority columns/metrics as the
terminal narrows so borders and columns never overflow (overflow is what makes Rich wrap
and break the layout)."""

from __future__ import annotations

import pytest
from rich.console import Console

from reconmatrix.application.pipeline.progress import ProgressTracker
from reconmatrix.cli.ui import _RESERVED_LINES, _layout_tier, _ProgressView
from reconmatrix.core.enums import PipelineStage, PluginStatus
from reconmatrix.core.events import EventBus, PluginFinished, PluginStarted


def _view() -> _ProgressView:
    bus = EventBus()
    tracker = ProgressTracker(
        [
            ("employee-osint-collector-with-a-very-long-name", PipelineStage.OSINT_COLLECTION),
            ("subfinder", PipelineStage.SUBDOMAIN_ENUM),
            ("feroxbuster", PipelineStage.DIRECTORY_DISCOVERY),
        ]
    )
    tracker.attach(bus)
    bus.publish(
        PluginStarted(scan_id="s", stage=PipelineStage.SUBDOMAIN_ENUM, plugin_name="subfinder")
    )
    bus.publish(
        PluginFinished(
            scan_id="s",
            stage=PipelineStage.DIRECTORY_DISCOVERY,
            plugin_name="feroxbuster",
            status=PluginStatus.FAILED,
            item_count=0,
            duration_seconds=12.3,
            error_message="binary not found on PATH — install feroxbuster to enable it",
        )
    )
    return _ProgressView(tracker)


def test_layout_tiers_by_width() -> None:
    assert _layout_tier(50) == "compact"
    assert _layout_tier(80) == "condensed"
    assert _layout_tier(130) == "wide"


@pytest.mark.parametrize("width", [40, 50, 64, 80, 99, 100, 130, 200])
def test_render_never_overflows_terminal_width(width: int) -> None:
    console = Console(width=width, force_terminal=False, no_color=True)
    with console.capture() as cap:
        console.print(_view())
    over = [len(line) for line in cap.get().splitlines() if len(line) > width]
    assert not over, f"lines exceed width {width}: {over}"


def test_wide_layout_shows_full_columns_narrow_drops_them() -> None:
    def render(width: int) -> str:
        console = Console(width=width, force_terminal=False, no_color=True)
        with console.capture() as cap:
            console.print(_view())
        return cap.get()

    wide = render(130)
    assert "Stage" in wide and "Note" in wide and "Duration" in wide

    compact = render(50)
    # Compact keeps only the essentials; Stage/Items/Note are dropped.
    assert "Stage" not in compact
    assert "Note" not in compact
    # The over-long plugin name is truncated, not wrapped onto a second line.
    assert "employee-osint-collector-with-a-very-long-name" not in compact


def _big_view(running: int = 4, failed: int = 1, done: int = 5, queued: int = 30) -> _ProgressView:
    """A tracker with many plugins in mixed states, like a real mid-scan snapshot."""
    specs = []
    for idx in range(running + failed + done + queued):
        specs.append((f"plugin-{idx:02d}", PipelineStage.URL_COLLECTION))
    bus = EventBus()
    tracker = ProgressTracker(specs)
    tracker.attach(bus)
    names = [s[0] for s in specs]
    cur = 0
    for _ in range(running):  # started but not finished -> running
        bus.publish(
            PluginStarted(scan_id="s", stage=PipelineStage.URL_COLLECTION, plugin_name=names[cur])
        )
        cur += 1
    for _ in range(failed):
        bus.publish(
            PluginFinished(
                scan_id="s", stage=PipelineStage.URL_COLLECTION, plugin_name=names[cur],
                status=PluginStatus.FAILED, item_count=0, duration_seconds=3.0,
                error_message="boom",
            )
        )
        cur += 1
    for _ in range(done):
        bus.publish(
            PluginFinished(
                scan_id="s", stage=PipelineStage.URL_COLLECTION, plugin_name=names[cur],
                status=PluginStatus.SUCCESS, item_count=7, duration_seconds=1.0,
            )
        )
        cur += 1
    # the remaining `queued` plugins stay PENDING
    return _ProgressView(tracker)


def test_short_terminal_keeps_running_and_failed_and_summarises_rest() -> None:
    view = _big_view(running=4, failed=1, done=5, queued=30)
    console = Console(width=130, height=24, force_terminal=False, no_color=True)
    with console.capture() as cap:
        console.print(view)
    out = cap.get()
    lines = out.splitlines()
    # The view trims itself to the terminal — it never renders all 40 rows into 24 lines.
    assert len(lines) <= 24
    # Running and failed rows survive the trim; the rest collapse into a summary line.
    assert "running" in out
    assert "failed" in out
    assert "not shown" in out


def test_tall_terminal_shows_every_row_without_summary() -> None:
    view = _big_view(running=4, failed=1, done=5, queued=30)
    height = 40 + _RESERVED_LINES + 5  # comfortably taller than the 40 rows
    console = Console(width=130, height=height, force_terminal=False, no_color=True)
    with console.capture() as cap:
        console.print(view)
    out = cap.get()
    assert "not shown" not in out  # everything fits, so no truncation summary
    assert out.count("queued") >= 30  # all pending rows present


def test_select_visible_rows_prioritises_running_and_failed() -> None:

    view = _big_view(running=4, failed=1, done=5, queued=30)
    snapshot = view._tracker.snapshot()
    rows_sorted = sorted(snapshot.rows, key=lambda r: r.name)
    shown, hidden = _ProgressView._select_visible_rows(rows_sorted, budget=12)
    assert len(shown) <= 12
    # every running/failed row is retained even though space is tight
    high = {PluginStatus.RUNNING, PluginStatus.FAILED}
    assert all(r.status not in high for r in rows_sorted if r not in shown)
    assert sum(hidden.values()) == len(rows_sorted) - len(shown)
