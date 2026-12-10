"""Bounded recursive asset-discovery engine.

A breadth-first crawler over *in-scope* assets. From each seed it follows HTML links, JS
imports/fetch targets, CSS references, XML/sitemap/RSS entries, JSON URL values, source-map
sources, and OpenAPI/Swagger paths — re-checking scope before every enqueue so a third-party
reference never pulls an out-of-scope host into the crawl.

Every limit the mandate requires is enforced: a visited graph keyed by normalized URL (no
cycles, no duplicate work), a maximum depth, a total request budget, a distinct-host cap, a
per-response size cap (applied by the fetcher), a wall-clock time budget, and bounded
concurrency. It terminates when the frontier is empty or any budget is hit, and returns
whatever it found so far (partial results on timeout/failure are kept).

The fetcher is injected (``Fetcher``), so the engine is fully testable offline without any
network, and the same engine backs the production plugin (which injects an HTTP fetcher).
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

from reconmatrix.application.services import link_extraction as lx
from reconmatrix.application.services.normalizer import normalize_url


@dataclass(frozen=True, slots=True)
class FetchedAsset:
    url: str
    status: int
    content_type: str
    body: str


# A fetcher returns the asset, or None on a network-level failure / size rejection.
Fetcher = Callable[[str], Awaitable[FetchedAsset | None]]
# Scope predicate: is this hostname authorized? (ScopeMatcher.is_in_scope)
ScopeCheck = Callable[[str], bool]


@dataclass(slots=True)
class CrawlLimits:
    max_depth: int = 2
    max_requests: int = 400
    max_hosts: int = 25
    concurrency: int = 6
    time_budget_seconds: float = 180.0
    fetch_specs: bool = True


@dataclass(slots=True)
class DiscoveredUrl:
    url: str  # normalized
    reason: str  # why it was discovered
    depth: int
    source_url: str | None


@dataclass(slots=True)
class CrawlResult:
    urls: dict[str, DiscoveredUrl] = field(default_factory=dict)  # normalized url -> record
    api_endpoints: list[lx.ApiEndpoint] = field(default_factory=list)
    graphql_endpoints: set[str] = field(default_factory=set)
    requests_made: int = 0
    stopped_reason: str = "frontier_empty"
    out_of_scope_skipped: int = 0
    hosts_seen: set[str] = field(default_factory=set)


def _host(url: str) -> str:
    from urllib.parse import urlsplit

    return (urlsplit(url).hostname or "").lower()


def _norm(url: str) -> str | None:
    try:
        return normalize_url(url)
    except ValueError:
        return None


async def crawl(
    seeds: list[str],
    fetcher: Fetcher,
    in_scope: ScopeCheck,
    limits: CrawlLimits | None = None,
    *,
    clock: Callable[[], float] = time.monotonic,
) -> CrawlResult:
    limits = limits or CrawlLimits()
    result = CrawlResult()
    deadline = clock() + limits.time_budget_seconds if limits.time_budget_seconds > 0 else None

    # Frontier entries: (normalized_url, depth, reason, source). Depth 0 = a seed.
    visited: set[str] = set()
    frontier: list[tuple[str, int, str, str | None]] = []

    def enqueue(raw: str, depth: int, reason: str, source: str | None) -> None:
        normalized = _norm(raw)
        if normalized is None or normalized in visited:
            return
        host = _host(normalized)
        if not host or not in_scope(host):
            result.out_of_scope_skipped += 1
            return
        # Record the discovery even if we won't fetch it (depth/budget) — it is still a
        # real in-scope asset for the inventory.
        if normalized not in result.urls:
            result.urls[normalized] = DiscoveredUrl(normalized, reason, depth, source)
        if lx.looks_like_graphql(normalized):
            result.graphql_endpoints.add(normalized)
        if depth > limits.max_depth:
            return
        if host not in result.hosts_seen and len(result.hosts_seen) >= limits.max_hosts:
            return  # new host would exceed the distinct-host cap
        visited.add(normalized)
        result.hosts_seen.add(host)
        frontier.append((normalized, depth, reason, source))

    for seed in seeds:
        enqueue(seed, 0, "seed", None)

    semaphore = asyncio.Semaphore(max(1, limits.concurrency))

    async def process(url: str, depth: int) -> list[tuple[str, int, str, str | None]]:
        async with semaphore:
            asset = await fetcher(url)
        if asset is None:
            return []
        return _extract_children(asset, depth, limits, result)

    # BFS by depth level so concurrency applies within a level and budgets are checked
    # between levels.
    while frontier:
        if deadline is not None and clock() >= deadline:
            result.stopped_reason = "time_budget"
            break
        if result.requests_made >= limits.max_requests:
            result.stopped_reason = "request_budget"
            break

        # Take a batch up to the remaining request budget.
        remaining = limits.max_requests - result.requests_made
        batch = frontier[:remaining]
        del frontier[: len(batch)]
        result.requests_made += len(batch)

        try:
            children_lists = await asyncio.gather(
                *(process(url, depth) for url, depth, _reason, _src in batch)
            )
        except asyncio.CancelledError:
            result.stopped_reason = "cancelled"
            raise
        for (parent_url, depth, _r, _s), children in zip(batch, children_lists, strict=True):
            for raw, _d, reason, _src in children:
                enqueue(raw, depth + 1, reason, parent_url)

    return result


def _extract_children(
    asset: FetchedAsset, depth: int, limits: CrawlLimits, result: CrawlResult
) -> list[tuple[str, int, str, str | None]]:
    kind = lx.kind_for(asset.content_type, asset.url)
    links: list[lx.Link] = []
    if kind == "html":
        links = list(lx.extract_html(asset.url, asset.body))
    elif kind == "js":
        links = list(lx.extract_js(asset.url, asset.body))
    elif kind == "css":
        links = list(lx.extract_css(asset.url, asset.body))
    elif kind == "xml":
        links = list(lx.extract_xml(asset.url, asset.body))
    elif kind == "json":
        links, endpoints = lx.extract_json(asset.url, asset.body)
        if limits.fetch_specs:
            result.api_endpoints.extend(endpoints)
    return [(link.url, depth, link.reason, asset.url) for link in links]
