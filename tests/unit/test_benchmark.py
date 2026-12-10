"""Offline performance-regression guards for the crawler benchmark harness. Fast and
deterministic — asserts the measured properties the benchmark exists to protect, without
timing-sensitive thresholds."""

from __future__ import annotations

import asyncio
import importlib.util
import sys
from pathlib import Path

from reconmatrix.application.services.crawler import CrawlLimits, crawl

# scripts/ is not an installed package; load the benchmark module by path. It is registered
# in sys.modules before execution so its dataclass can resolve its own module.
_spec = importlib.util.spec_from_file_location(
    "reconmatrix_benchmark", Path(__file__).resolve().parents[2] / "scripts" / "benchmark.py"
)
assert _spec and _spec.loader
bench = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = bench
_spec.loader.exec_module(bench)


def _in_scope(host: str) -> bool:
    return host == "ex.com"


def test_dedup_avoids_cyclic_refetching() -> None:
    # A cyclic site: the real engine visits each page once; a naive no-dedup crawler would
    # loop until the request budget, so the "duplicate fetches avoided" is large.
    site = bench._make_site(pages=40, fanout=3, cycle=True)
    fetch, _ = bench._fetcher(site)
    limits = CrawlLimits(max_depth=6, max_requests=5000, max_hosts=5, time_budget_seconds=0)
    result = asyncio.run(crawl(["https://ex.com/p0"], fetch, _in_scope, limits))
    # Every page fetched at most once (no duplicates).
    assert result.requests_made <= len(site)
    naive_reqs, _ = asyncio.run(
        bench._naive_crawl(["https://ex.com/p0"], site, CrawlLimits(max_requests=5000))
    )
    assert naive_reqs >= 5000  # the naive baseline cycles to the budget
    assert naive_reqs - result.requests_made > 1000  # large duplicate work avoided


def test_openapi_endpoints_scale_with_spec() -> None:
    results = bench.run()
    # 25 spec paths × 2 methods = 50 endpoints in every scenario.
    assert all(b.api_endpoints == 50 for b in results)


def test_deeper_recursion_discovers_at_least_as_much() -> None:
    results = {b.scenario: b for b in bench.run()}
    shallow = results["pages=50 fanout=3 depth=2 conc=6"]
    deep = results["pages=50 fanout=3 depth=4 conc=6"]
    assert deep.unique_urls >= shallow.unique_urls


def test_memory_stays_bounded() -> None:
    results = bench.run()
    # Synthetic sites are small; peak tracemalloc should be well under 50 MiB.
    assert all(b.peak_kib < 50_000 for b in results)
