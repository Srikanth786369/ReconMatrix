"""Host resource detection → adaptive concurrency.

Recon work is overwhelmingly I/O-bound (waiting on subprocesses and network), so the
sweet spot is a small multiple of the CPU count, capped by available RAM so a large scope
can't OOM the box. Pure, dependency-free (stdlib only), and unit-testable via injected
values — this is what lets ``max_concurrent_processes = 0`` mean "auto" and what enforces
the ``max_ram_mb`` ceiling as a concurrency cap (a safe, non-runtime-pausing form of the
memory limit).
"""

from __future__ import annotations

import os

# Rough working-set budget per concurrent worker (a recon subprocess + its buffers). Used
# only to translate a RAM ceiling into a concurrency cap — deliberately conservative.
_PER_WORKER_MB = 150
# I/O-bound work benefits from oversubscribing the CPUs; kept modest to stay polite.
_CPU_MULTIPLIER = 2
_MIN_CONCURRENCY = 2
_MAX_AUTO_CONCURRENCY = 32


def detect_cpu_count() -> int:
    return os.cpu_count() or 1


def detect_total_ram_mb() -> int | None:
    """Total physical RAM in MB, or None if it can't be determined portably."""
    try:
        with open("/proc/meminfo") as handle:
            for line in handle:
                if line.startswith("MemTotal:"):
                    return int(line.split()[1]) // 1024
    except (OSError, ValueError, IndexError):
        pass
    try:
        pages = os.sysconf("SC_PHYS_PAGES")
        page_size = os.sysconf("SC_PAGE_SIZE")
        return (pages * page_size) // (1024 * 1024)
    except (ValueError, OSError, AttributeError):
        return None


def auto_concurrency(cpu: int | None = None, ram_mb: int | None = None) -> int:
    """Recommended concurrency for this host: ``cpu * multiplier``, RAM-capped."""
    cpu = cpu if cpu is not None else detect_cpu_count()
    ram_mb = ram_mb if ram_mb is not None else detect_total_ram_mb()
    limit = cpu * _CPU_MULTIPLIER
    if ram_mb:
        limit = min(limit, max(_MIN_CONCURRENCY, ram_mb // _PER_WORKER_MB))
    return max(_MIN_CONCURRENCY, min(limit, _MAX_AUTO_CONCURRENCY))


def resolve_concurrency(
    configured: int,
    max_ram_mb: int,
    *,
    cpu: int | None = None,
    ram_mb: int | None = None,
) -> int:
    """Resolve the effective process concurrency.

    ``configured <= 0`` means "auto-detect from CPU/RAM". Any positive value is honoured
    as-is (preserving historical behaviour), and either way the result is capped so it
    never implies more than ``max_ram_mb`` of worker working set — that's the memory-limit
    enforcement, applied without pausing anything at runtime.
    """
    base = auto_concurrency(cpu=cpu, ram_mb=ram_mb) if configured <= 0 else configured
    if max_ram_mb > 0:
        base = min(base, max(_MIN_CONCURRENCY, max_ram_mb // _PER_WORKER_MB))
    return max(1, base)
