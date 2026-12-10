"""Commercial real-time scan UI — a Rich Live view driven by :class:`ProgressTracker`.

The header shows an animated spinner, an overall progress bar, percentage, elapsed/ETA,
the currently-running stage(s), and live queued/running/ok/failed counts. The table below
lists every plugin with a colour-coded status, item count, duration, and note. The view
re-renders itself on a timer (``__rich__`` recomputes from a fresh tracker snapshot each
refresh), so elapsed/ETA/spinner animate even between events.
"""

from __future__ import annotations

from collections import Counter
from types import TracebackType

from rich.console import Console, ConsoleOptions, RenderableType, RenderResult
from rich.live import Live
from rich.panel import Panel
from rich.progress_bar import ProgressBar
from rich.spinner import Spinner
from rich.table import Table
from rich.text import Text

from reconmatrix.application.pipeline.progress import (
    PluginRow,
    ProgressSnapshot,
    ProgressTracker,
)
from reconmatrix.core.enums import PluginStatus, ScanStatus

# Per-status (label, Rich style) for the table's Status column.
_STATUS_DISPLAY: dict[PluginStatus, tuple[str, str]] = {
    PluginStatus.PENDING: ("queued", "dim"),
    PluginStatus.RUNNING: ("running", "yellow"),
    PluginStatus.SUCCESS: ("done", "green"),
    PluginStatus.FAILED: ("failed", "red"),
    PluginStatus.TIMED_OUT: ("timeout", "red"),
    PluginStatus.SKIPPED: ("skipped", "cyan"),
    PluginStatus.CANCELLED: ("cancelled", "red"),
}

# Ordering so running plugins float to the top, then queued, then finished.
_STATUS_SORT: dict[PluginStatus, int] = {
    PluginStatus.RUNNING: 0,
    PluginStatus.PENDING: 1,
    PluginStatus.FAILED: 2,
    PluginStatus.TIMED_OUT: 2,
    PluginStatus.CANCELLED: 2,
    PluginStatus.SUCCESS: 3,
    PluginStatus.SKIPPED: 4,
}

# Rows that must stay visible even when the terminal is too short to show every plugin:
# what's happening right now, and anything that failed and needs attention.
_HIGH_PRIORITY: frozenset[PluginStatus] = frozenset(
    {
        PluginStatus.RUNNING,
        PluginStatus.FAILED,
        PluginStatus.TIMED_OUT,
        PluginStatus.CANCELLED,
    }
)

# Non-row vertical overhead the view always draws: the header panel (~6 lines) plus the
# table's border/header chrome (~4 lines), with one line of safety margin. The remaining
# terminal height is the row budget — so with a large font (few terminal rows) the table
# trims itself to fit instead of overflowing and getting cropped by Rich's Live view.
_RESERVED_LINES = 11

STATUS_MESSAGE = {
    ScanStatus.COMPLETED: "[bold green]Scan complete.[/bold green]",
    ScanStatus.CANCELLED: "[bold yellow]Scan cancelled.[/bold yellow]",
    ScanStatus.FAILED: "[bold red]Scan failed.[/bold red]",
}


def format_duration(seconds: float | None) -> str:
    if seconds is None:
        return "—"
    total = int(seconds)
    if total < 60:
        return f"{total}s"
    minutes, secs = divmod(total, 60)
    if minutes < 60:
        return f"{minutes}m{secs:02d}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h{minutes:02d}m"


# Terminal-width breakpoints. Below ``_COMPACT`` only the essentials fit; between the two
# a mid-density layout; at/above ``_WIDE`` the full six-column table. Chosen so borders and
# columns never overflow (which is what makes Rich wrap and break the layout).
_COMPACT_MAX = 64
_WIDE_MIN = 100


def _layout_tier(width: int) -> str:
    if width < _COMPACT_MAX:
        return "compact"
    if width < _WIDE_MIN:
        return "condensed"
    return "wide"


class _ProgressView:
    """A self-refreshing, width-responsive Rich renderable built from the tracker's live
    snapshot. Implements ``__rich_console__`` (rather than ``__rich__``) so it can read the
    available terminal width each refresh and drop low-priority columns/metrics as the
    terminal narrows, instead of letting Rich wrap and break the layout."""

    def __init__(self, tracker: ProgressTracker) -> None:
        self._tracker = tracker
        self._spinner = Spinner("dots", style="cyan")

    def __rich_console__(self, console: Console, options: ConsoleOptions) -> RenderResult:
        snapshot = self._tracker.snapshot()
        tier = _layout_tier(options.max_width)
        height = options.height or console.size.height or 25
        row_budget = max(height - _RESERVED_LINES, 3)
        rows_sorted = sorted(
            snapshot.rows, key=lambda r: (_STATUS_SORT.get(r.status, 9), r.stage, r.name)
        )
        shown, hidden = self._select_visible_rows(rows_sorted, row_budget)
        yield Panel(self._header(snapshot, tier), border_style="cyan", padding=(0, 1))
        yield self._table(shown, tier)
        if hidden:
            # A full-width line under the table (not a cramped cell) so the whole hint —
            # including how to see every row — stays readable.
            yield Text(self._hidden_summary(hidden), style="dim italic", no_wrap=True,
                       overflow="ellipsis")

    def _header(self, snapshot: ProgressSnapshot, tier: str) -> RenderableType:
        title = Table.grid(padding=(0, 1))
        if tier == "wide":
            title.add_row(
                self._spinner,
                Text("ReconMatrix Recon", style="bold cyan"),
                Text("scan progress", style="dim"),
            )
        else:
            title.add_row(self._spinner, Text("ReconMatrix Recon", style="bold cyan"))

        bar = ProgressBar(total=max(snapshot.total, 1), completed=snapshot.completed)

        # A one-column grid (rather than a Group) reliably renders each element on its own
        # line — a bare Group can drop the renderable that follows a ProgressBar.
        grid = Table.grid(expand=True)
        grid.add_column()
        for renderable in (title, bar, self._stats(snapshot, tier), self._timing(snapshot, tier)):
            grid.add_row(renderable)
        return grid

    def _stats(self, s: ProgressSnapshot, tier: str) -> Text:
        failed_style = "red" if s.failed else "dim"
        if tier == "compact":
            text = Text.assemble(
                (f"{s.percentage:4.0f}%", "bold"),
                ("  ok ", "dim"), (str(s.succeeded), "green"),
                ("  fail ", "dim"), (str(s.failed), failed_style),
            )
        elif tier == "condensed":
            text = Text.assemble(
                (f"{s.percentage:5.1f}%", "bold"),
                (f"  {s.completed}/{s.total}", ""),
                ("  run ", "dim"), (str(s.running), "yellow"),
                ("  ok ", "dim"), (str(s.succeeded), "green"),
                ("  fail ", "dim"), (str(s.failed), failed_style),
            )
        else:
            text = Text.assemble(
                (f"{s.percentage:5.1f}%", "bold"),
                (f"  {s.completed}/{s.total} plugins", ""),
                ("   running ", "dim"), (str(s.running), "yellow"),
                ("   queued ", "dim"), (str(s.queued), "white"),
                ("   ok ", "dim"), (str(s.succeeded), "green"),
                ("   failed ", "dim"), (str(s.failed), failed_style),
            )
        text.no_wrap = True
        text.overflow = "ellipsis"
        return text

    def _timing(self, s: ProgressSnapshot, tier: str) -> Text:
        elapsed = format_duration(s.elapsed_seconds)
        eta = format_duration(s.eta_seconds)
        if tier == "compact":
            text = Text.assemble(("elapsed ", "dim"), (elapsed, ""), ("  eta ", "dim"), (eta, ""))
        else:
            stage = ", ".join(s.running_stages) if s.running_stages else "finishing"
            gap = "   " if tier == "wide" else "  "
            text = Text.assemble(
                ("elapsed ", "dim"), (elapsed, ""),
                (f"{gap}eta ", "dim"), (eta, ""),
                (f"{gap}stage ", "dim"), (stage, "cyan"),
            )
        text.no_wrap = True
        text.overflow = "ellipsis"
        return text

    def _table(self, rows: list[PluginRow], tier: str) -> Table:
        # expand=True + ratio/proportional columns (never a fixed pixel width) means the
        # table always stretches to the *current* terminal width — which __rich_console__
        # re-reads every refresh, so the layout rebuilds itself on resize (item 1). Text
        # columns fold (wrap) rather than truncate; only short categorical columns ellipsize.
        table = Table(expand=True, header_style="bold", pad_edge=False)
        if tier == "compact":
            table.add_column("Plugin", overflow="fold", ratio=3)
            table.add_column("Status", no_wrap=True, ratio=2)
            table.add_column("Time", justify="right", no_wrap=True, ratio=2)
        elif tier == "condensed":
            table.add_column("Plugin", overflow="fold", ratio=4)
            table.add_column("Status", no_wrap=True, ratio=2)
            table.add_column("Items", justify="right", no_wrap=True, ratio=1)
            table.add_column("Time", justify="right", no_wrap=True, ratio=2)
        else:
            table.add_column("Plugin", overflow="fold", ratio=3)
            table.add_column("Stage", no_wrap=True, overflow="ellipsis", ratio=2)
            table.add_column("Status", no_wrap=True, ratio=1)
            table.add_column("Items", justify="right", ratio=1)
            table.add_column("Duration", justify="right", ratio=1)
            table.add_column("Note", overflow="fold", ratio=4)

        for row in rows:
            label, style = _STATUS_DISPLAY.get(row.status, (row.status.value, ""))
            items = "" if row.status is PluginStatus.PENDING else str(row.items)
            duration = format_duration(row.duration_seconds)
            status_cell = Text(label, style=style)
            if tier == "compact":
                table.add_row(row.name, status_cell, duration)
            elif tier == "condensed":
                table.add_row(row.name, status_cell, items, duration)
            else:
                note_style = "red" if style == "red" else "dim"
                table.add_row(
                    row.name, row.stage, status_cell, items, duration,
                    Text(row.message, style=note_style),
                )
        return table

    @staticmethod
    def _select_visible_rows(
        rows_sorted: list[PluginRow], budget: int
    ) -> tuple[list[PluginRow], Counter[PluginStatus]]:
        """Pick the rows to display when they don't all fit in ``budget`` lines.

        Running and failed plugins are always kept (that's the live state worth watching);
        the remaining space is filled with the rest in their existing sort order. Returns
        the rows to render plus a per-status count of everything that was hidden. When all
        rows fit, every row is returned and the hidden count is empty.
        """
        if len(rows_sorted) <= budget:
            return rows_sorted, Counter()
        budget = max(budget - 1, 1)  # one line is spent on the "+N not shown" summary row
        keep = [False] * len(rows_sorted)
        used = 0
        for i, row in enumerate(rows_sorted):
            if row.status in _HIGH_PRIORITY and used < budget:
                keep[i] = True
                used += 1
        for i in range(len(rows_sorted)):
            if not keep[i] and used < budget:
                keep[i] = True
                used += 1
        shown = [row for i, row in enumerate(rows_sorted) if keep[i]]
        hidden = Counter(row.status for i, row in enumerate(rows_sorted) if not keep[i])
        return shown, hidden

    @staticmethod
    def _hidden_summary(hidden: Counter[PluginStatus]) -> str:
        """One-line summary of the rows that didn't fit, e.g.
        ``… +30 not shown: 25 queued, 5 done — shrink terminal font to see all``."""
        total = sum(hidden.values())
        parts = [
            f"{count} {_STATUS_DISPLAY.get(status, (status.value, ''))[0]}"
            for status, count in sorted(
                hidden.items(), key=lambda kv: _STATUS_SORT.get(kv[0], 9)
            )
        ]
        return f"… +{total} not shown: {', '.join(parts)} — shrink terminal font to see all"


class ScanProgressUI:
    """Renders a live-updating scan view from a :class:`ProgressTracker`."""

    def __init__(self, console: Console, tracker: ProgressTracker) -> None:
        self._live = Live(_ProgressView(tracker), console=console, refresh_per_second=8)

    def __enter__(self) -> ScanProgressUI:
        self._live.__enter__()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self._live.__exit__(exc_type, exc_value, traceback)
