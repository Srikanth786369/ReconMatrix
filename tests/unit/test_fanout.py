"""Bounded fan-out: concurrency cap, input order, wall-clock budget, cancellation."""

from __future__ import annotations

import asyncio
import time

import pytest

from reconmatrix.application.plugins.fanout import bounded_fanout
from reconmatrix.infrastructure.config.settings import Settings


async def test_respects_concurrency_and_preserves_order() -> None:
    in_flight = 0
    peak = 0

    async def work(n: int) -> int:
        nonlocal in_flight, peak
        in_flight += 1
        peak = max(peak, in_flight)
        await asyncio.sleep(0.01 * (5 - n % 5))  # finish out of order
        in_flight -= 1
        return n * 10

    out = await bounded_fanout(list(range(12)), work, concurrency=3, budget_seconds=0)
    assert peak == 3
    assert out.results == [n * 10 for n in range(12)]
    assert out.skipped == [] and out.note("hosts") is None


async def test_budget_stops_new_starts_and_reports_skipped() -> None:
    # A fake clock: the deadline passes after the first two starts.
    ticks = iter([0.0, 0.0, 0.0, 100.0, 100.0, 100.0, 100.0])

    async def work(n: int) -> int:
        await asyncio.sleep(0)
        return n

    out = await bounded_fanout(
        ["a", "b", "c", "d"], work, concurrency=2, budget_seconds=10, clock=lambda: next(ticks)
    )
    assert out.results == ["a", "b"]
    assert out.skipped == ["c", "d"]
    assert out.note("hosts") == (
        "time budget reached: 2 of 4 hosts not scanned "
        "(raise concurrency.fanout_budget_seconds, or 0 for no limit)"
    )


async def test_budget_bounds_wall_clock_regression_benchmark() -> None:
    # 25 "hosts" × 0.1 s at 2 parallel: unbounded ≈ 1.3 s. With a 0.25 s budget the
    # fan-out must finish within budget + one task (+ scheduling slack).
    async def slow(n: int) -> int:
        await asyncio.sleep(0.1)
        return n

    start = time.monotonic()
    out = await bounded_fanout(list(range(25)), slow, concurrency=2, budget_seconds=0.25)
    elapsed = time.monotonic() - start
    assert elapsed < 0.25 + 0.1 + 0.15, elapsed
    assert 0 < len(out.results) < 25
    assert len(out.results) + len(out.skipped) == 25


async def test_cancellation_reaps_in_flight_workers() -> None:
    cancelled: list[int] = []

    async def hang(n: int) -> int:
        try:
            await asyncio.sleep(30)
        except asyncio.CancelledError:
            cancelled.append(n)
            raise
        return n

    task = asyncio.ensure_future(bounded_fanout([1, 2, 3], hang, concurrency=2,
                                                budget_seconds=0))
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert sorted(cancelled) == [1, 2]  # both in-flight workers were cancelled, none orphaned


def test_budget_scales_with_scan_mode() -> None:
    assert Settings(scan_mode="normal").fanout_budget_seconds == 900
    assert Settings(scan_mode="fast").fanout_budget_seconds == 450
    assert Settings(scan_mode="deep").fanout_budget_seconds == 2700
    unlimited = Settings(concurrency={"fanout_budget_seconds": 0})
    assert unlimited.fanout_budget_seconds == 0
