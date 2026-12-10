"""WeightedSemaphore / Scheduler: concurrency bounds and weighted (heavy-plugin) slots."""

from __future__ import annotations

import asyncio

import pytest

from reconmatrix.application.pipeline.scheduler import Scheduler, WeightedSemaphore


@pytest.mark.asyncio
async def test_weighted_semaphore_blocks_until_permits_free() -> None:
    sem = WeightedSemaphore(2)
    await sem.acquire(2)  # take the whole pool
    acquired: list[bool] = []

    async def take() -> None:
        await sem.acquire(1)
        acquired.append(True)

    task = asyncio.ensure_future(take())
    await asyncio.sleep(0.02)
    assert acquired == []  # still blocked — no permits available

    await sem.release(2)
    await asyncio.wait_for(task, timeout=1)
    assert acquired == [True]


@pytest.mark.asyncio
async def test_weight_larger_than_pool_is_capped_not_deadlocked() -> None:
    sem = WeightedSemaphore(2)
    # asking for more than the pool holds is capped to the pool, so it still succeeds.
    await asyncio.wait_for(sem.acquire(5), timeout=1)


@pytest.mark.asyncio
async def test_scheduler_slot_bounds_concurrency() -> None:
    sched = Scheduler(max_concurrent=2)
    running = 0
    peak = 0

    async def work() -> None:
        nonlocal running, peak
        async with sched.slot(1):
            running += 1
            peak = max(peak, running)
            await asyncio.sleep(0.02)
            running -= 1

    await asyncio.gather(*(work() for _ in range(6)))
    assert peak <= 2


@pytest.mark.asyncio
async def test_full_weight_task_runs_exclusively() -> None:
    sched = Scheduler(max_concurrent=2)
    events: list[str] = []

    async def heavy() -> None:
        async with sched.slot(2):  # consumes the whole pool
            events.append("heavy-start")
            await asyncio.sleep(0.03)
            events.append("heavy-end")

    async def light() -> None:
        await asyncio.sleep(0.01)  # let heavy grab the pool first
        async with sched.slot(1):
            events.append("light")

    await asyncio.gather(heavy(), light())
    # the weight-2 task holds all slots, so the light task cannot interleave.
    assert events == ["heavy-start", "heavy-end", "light"]
