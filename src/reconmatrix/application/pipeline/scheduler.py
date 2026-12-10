"""Bounds how much work runs concurrently. Plugins declare a ``weight`` (how many of the
configured concurrency slots they consume) so heavy tools — a per-host feroxbuster fan-out
or a big httpx URL probe — throttle themselves relative to light ones, without a separate
knob per tool.

The underlying :class:`WeightedSemaphore` acquires all of a request's permits atomically
under a condition lock, so it can never deadlock the way a naive "acquire N permits in a
loop" would (two tasks each grabbing some permits and waiting forever for the rest).
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager


class WeightedSemaphore:
    """A counting semaphore that hands out ``weight`` permits per acquire, atomically."""

    def __init__(self, total: int) -> None:
        if total < 1:
            raise ValueError("total must be >= 1")
        self._total = total
        self._available = total
        self._condition = asyncio.Condition()

    async def acquire(self, weight: int) -> None:
        # A single request never asks for more than the whole pool (else it could never be
        # satisfied); heavy plugins simply run alone.
        weight = max(1, min(weight, self._total))
        async with self._condition:
            while self._available < weight:
                await self._condition.wait()
            self._available -= weight

    async def release(self, weight: int) -> None:
        weight = max(1, min(weight, self._total))
        async with self._condition:
            self._available += weight
            self._condition.notify_all()


class Scheduler:
    def __init__(self, max_concurrent: int) -> None:
        if max_concurrent < 1:
            raise ValueError("max_concurrent must be >= 1")
        self._max_concurrent = max_concurrent
        self._semaphore = WeightedSemaphore(max_concurrent)

    @property
    def max_concurrent(self) -> int:
        return self._max_concurrent

    @asynccontextmanager
    async def slot(self, weight: int = 1) -> AsyncIterator[None]:
        """Acquire ``weight`` concurrency slots for the duration of the ``async with``."""
        await self._semaphore.acquire(weight)
        try:
            yield
        finally:
            await self._semaphore.release(weight)
