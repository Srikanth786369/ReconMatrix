"""Bounded fan-out for plugins that run a tool once per host/IP (feroxbuster, nmap,
gowitness).

Why a wall-clock budget: each sub-run has its own timeout, but the plugin as a whole had
none, so its worst case grew linearly with the number of targets — feroxbuster's default
25 hosts / 2 parallel × 180 s is ~39 min of tail on a large scope, the dominant cause of
38-90 minute scans. With a budget, no *new* target starts once the budget is spent; runs
already in flight finish normally (each still bounded by its own timeout), so the plugin's
worst case is ``budget + one sub-run timeout``. Targets that never started are returned so
the plugin can record them — coverage is reduced visibly, never silently.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field


@dataclass(slots=True)
class FanoutResult[T, R]:
    results: list[R] = field(default_factory=list)
    skipped: list[T] = field(default_factory=list)  # never started: budget exhausted

    def note(self, noun: str) -> str | None:
        """Plugin-run caveat when the budget cut coverage, else ``None``."""
        if not self.skipped:
            return None
        total = len(self.results) + len(self.skipped)
        return (
            f"time budget reached: {len(self.skipped)} of {total} {noun} not scanned "
            "(raise concurrency.fanout_budget_seconds, or 0 for no limit)"
        )


async def bounded_fanout[T, R](
    items: Sequence[T],
    worker: Callable[[T], Awaitable[R]],
    *,
    concurrency: int,
    budget_seconds: float,
    clock: Callable[[], float] = time.monotonic,
) -> FanoutResult[T, R]:
    """Run ``worker`` over ``items`` with at most ``concurrency`` in flight, in input order
    (callers order targets most-valuable first). ``budget_seconds <= 0`` means unlimited.

    Workers are started lazily — the task count never exceeds ``concurrency`` — so a large
    target list never becomes an unbounded set of pending tasks.
    """
    outcome: FanoutResult[T, R] = FanoutResult()
    deadline = clock() + budget_seconds if budget_seconds > 0 else None
    pending: set[asyncio.Task[R]] = set()
    order: dict[asyncio.Task[R], int] = {}
    finished: list[tuple[int, R]] = []
    index = 0

    try:
        while index < len(items) or pending:
            while index < len(items) and len(pending) < max(1, concurrency):
                if deadline is not None and clock() >= deadline:
                    outcome.skipped.extend(items[index:])
                    index = len(items)
                    break
                task = asyncio.ensure_future(worker(items[index]))
                order[task] = index
                pending.add(task)
                index += 1
            if not pending:
                break
            done, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                finished.append((order.pop(task), task.result()))
    finally:
        # On cancellation (Ctrl+C) or a worker exception, never leave sibling workers
        # running unsupervised — cancel and reap them (ProcessRunner kills their process
        # groups on CancelledError) before propagating.
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)

    outcome.results = [result for _, result in sorted(finished, key=lambda pair: pair[0])]
    return outcome
