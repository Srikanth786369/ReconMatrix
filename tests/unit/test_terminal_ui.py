"""Responsive terminal UI (item 1): the live scan view must fill — and never overflow —
the current terminal width at every common size, rebuilding its layout as width changes."""

from __future__ import annotations

import re

from rich.console import Console

from reconmatrix.application.pipeline.progress import ProgressTracker
from reconmatrix.cli.ui import _layout_tier, _ProgressView
from reconmatrix.core.enums import PipelineStage

_ANSI = re.compile(r"\x1b\[[0-9;]*m")

_PLUGINS = [
    ("subfinder", PipelineStage.SUBDOMAIN_ENUM),
    ("httpx-url-probe", PipelineStage.URL_PROBE),
    ("feroxbuster-directory-discovery", PipelineStage.DIRECTORY_DISCOVERY),
    ("interesting-finding-detector", PipelineStage.URL_CLASSIFICATION),
]


def _render(width: int) -> list[str]:
    tracker = ProgressTracker(_PLUGINS)
    console = Console(width=width, force_terminal=True)
    with console.capture() as cap:
        console.print(_ProgressView(tracker))
    return [_ANSI.sub("", line).rstrip() for line in cap.get().splitlines()]


def test_no_overflow_at_any_width() -> None:
    for width in (80, 100, 120, 160, 200, 240):
        lines = _render(width)
        widest = max((len(line) for line in lines), default=0)
        assert widest <= width, f"overflow at width={width}: {widest} > {width}"


def test_table_fills_available_width() -> None:
    # The table must stretch to fill the terminal, not stay small with the right half empty.
    for width in (80, 100, 120, 160, 200, 240):
        lines = _render(width)
        widest = max((len(line) for line in lines), default=0)
        # allow a 2-col slack for terminal rounding; the layout should use nearly all width
        assert widest >= width - 2, f"table did not fill width={width}: only {widest}"


def test_layout_tiers_scale_with_width() -> None:
    assert _layout_tier(50) == "compact"
    assert _layout_tier(80) == "condensed"
    assert _layout_tier(100) == "wide"
    assert _layout_tier(240) == "wide"


def test_wide_tier_shows_all_columns() -> None:
    header_text = "\n".join(_render(200))
    for column in ("Plugin", "Stage", "Status", "Items", "Duration", "Note"):
        assert column in header_text
