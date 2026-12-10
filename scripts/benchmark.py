#!/usr/bin/env python3
"""Offline, mock-based performance benchmarks — no network, no real targets.

Measures the recursive crawler and the report pipeline over synthetic fixtures and prints a
table of: assets processed, unique URLs/endpoints, duplicate work avoided, wall-clock,
peak memory (tracemalloc), and behaviour across concurrency/recursion limits. It compares a
naive baseline (no visited-set dedup) against the real engine on the same fixture, so the
numbers are measured, not assumed.

Run: python scripts/benchmark.py  (or: python scripts/benchmark.py --json)
"""

from __future__ import annotations

import argparse
import asyncio
import json
import time
import tracemalloc
from dataclasses import asdict, dataclass

from reconmatrix.application.services.crawler import CrawlLimits, FetchedAsset, crawl


@dataclass
class Bench:
    scenario: str
    assets_processed: int
    unique_urls: int
    api_endpoints: int
    requests_made: int
    duplicate_fetches_avoided: int
    wall_clock_ms: float
    peak_kib: int
    stopped_reason: str


def _make_site(pages: int, fanout: int, cycle: bool) -> dict[str, tuple[str, str]]:
    """A synthetic site: `pages` HTML pages, each linking to `fanout` others (wrapping, so
    there are many cross-links and, with `cycle`, back-edges that a naive crawler refetches
    forever). Plus one OpenAPI spec with several paths."""
    site: dict[str, tuple[str, str]] = {}
    for i in range(pages):
        links = "".join(
            f'<a href="/p{(i + k + 1) % pages}">l</a>' for k in range(fanout)
        )
        if cycle:
            links += f'<a href="/p{max(0, i - 1)}">back</a>'
        links += '<script src="/app.js"></script>'
        site[f"https://ex.com/p{i}"] = ("text/html", links)
    site["https://ex.com/app.js"] = (
        "application/javascript",
        "".join(f'fetch("/api/v{i}/items");' for i in range(10)),
    )
    paths = ",".join(f'"/res{i}":{{"get":{{}},"post":{{}}}}' for i in range(25))
    site["https://ex.com/openapi.json"] = (
        "application/json",
        '{"openapi":"3.0.0","servers":[{"url":"https://ex.com/api"}],"paths":{' + paths + "}}",
    )
    return site


def _fetcher(site: dict[str, tuple[str, str]]):  # type: ignore[no-untyped-def]
    calls = {"n": 0}

    async def fetch(url: str) -> FetchedAsset | None:
        calls["n"] += 1
        if url not in site:
            return None
        ct, body = site[url]
        return FetchedAsset(url=url, status=200, content_type=ct, body=body)

    return fetch, calls


async def _naive_crawl(seeds, site, limits):  # type: ignore[no-untyped-def]
    """A deliberately naive baseline: BFS WITHOUT a visited set (re-fetches cycles), to show
    the duplicate work the real engine avoids. Bounded only by max_requests so it halts."""
    from reconmatrix.application.services import link_extraction as lx

    fetch, calls = _fetcher(site)
    frontier = list(seeds)
    seen_urls: set[str] = set()
    requests = 0
    while frontier and requests < limits.max_requests:
        url = frontier.pop(0)
        requests += 1
        asset = await fetch(url)
        if asset is None:
            continue
        seen_urls.add(url)
        kind = lx.kind_for(asset.content_type, asset.url)
        links = []
        if kind == "html":
            links = list(lx.extract_html(asset.url, asset.body))
        elif kind == "js":
            links = list(lx.extract_js(asset.url, asset.body))
        for link in links:
            frontier.append(link.url)  # no dedup → cycles re-enqueued
    return requests, len(seen_urls)


def _measure(scenario: str, coro_factory) -> Bench:  # type: ignore[no-untyped-def]
    tracemalloc.start()
    start = time.perf_counter()
    result = asyncio.run(coro_factory())
    elapsed = (time.perf_counter() - start) * 1000
    _current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return Bench(
        scenario=scenario,
        assets_processed=result.requests_made,
        unique_urls=len(result.urls),
        api_endpoints=len(result.api_endpoints),
        requests_made=result.requests_made,
        duplicate_fetches_avoided=0,
        wall_clock_ms=round(elapsed, 1),
        peak_kib=peak // 1024,
        stopped_reason=result.stopped_reason,
    )


def run() -> list[Bench]:
    results: list[Bench] = []
    in_scope = lambda h: h == "ex.com"  # noqa: E731
    seeds = ["https://ex.com/p0", "https://ex.com/openapi.json"]

    for pages, fanout in ((50, 3), (200, 4)):
        site = _make_site(pages, fanout, cycle=True)
        for conc in (1, 6, 12):
            for depth in (2, 4):
                fetch, _calls = _fetcher(site)
                limits = CrawlLimits(
                    max_depth=depth, max_requests=5000, max_hosts=5,
                    concurrency=conc, time_budget_seconds=0,
                )
                bench = _measure(
                    f"pages={pages} fanout={fanout} depth={depth} conc={conc}",
                    lambda f=fetch, s=seeds, i=in_scope, lim=limits: crawl(s, f, i, lim),
                )
                # Compare against the naive (no-dedup) baseline on the same fixture.
                naive_reqs, _naive_urls = asyncio.run(
                    _naive_crawl(seeds, site, CrawlLimits(max_requests=5000))
                )
                bench.duplicate_fetches_avoided = max(0, naive_reqs - bench.requests_made)
                results.append(bench)
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="emit JSON instead of a table")
    args = parser.parse_args()
    results = run()
    if args.json:
        print(json.dumps([asdict(b) for b in results], indent=2))
        return
    cols = ("scenario", "requests_made", "unique_urls", "api_endpoints",
            "duplicate_fetches_avoided", "wall_clock_ms", "peak_kib", "stopped_reason")
    widths = {c: max(len(c), *(len(str(getattr(b, c))) for b in results)) for c in cols}
    header = "  ".join(c.ljust(widths[c]) for c in cols)
    print(header)
    print("-" * len(header))
    for b in results:
        print("  ".join(str(getattr(b, c)).ljust(widths[c]) for c in cols))


if __name__ == "__main__":
    main()
