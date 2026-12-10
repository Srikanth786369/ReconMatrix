"""Bounded recursive crawler engine: traversal, scope enforcement, cycle prevention, and
every budget (depth / requests / hosts / time), all offline with an injected fetcher."""

from __future__ import annotations

import asyncio

from reconmatrix.application.services.crawler import (
    CrawlLimits,
    FetchedAsset,
    crawl,
)


def _site(pages: dict[str, tuple[str, str]]):  # type: ignore[no-untyped-def]
    """pages: url -> (content_type, body). Returns an async fetcher + a request counter."""
    calls: list[str] = []

    async def fetch(url: str) -> FetchedAsset | None:
        await asyncio.sleep(0)
        calls.append(url)
        if url not in pages:
            return None
        ct, body = pages[url]
        return FetchedAsset(url=url, status=200, content_type=ct, body=body)

    return fetch, calls


def _run(seeds, fetch, in_scope, limits=None, clock=None):  # type: ignore[no-untyped-def]
    kwargs = {"clock": clock} if clock else {}
    return asyncio.run(crawl(seeds, fetch, in_scope, limits, **kwargs))


IN_SCOPE = lambda h: h in ("ex.com", "api.ex.com")  # noqa: E731


def test_follows_in_scope_links_and_skips_third_party() -> None:
    fetch, calls = _site({
        "https://ex.com/": ("text/html",
            '<a href="/a">a</a><a href="https://ex.com/b">b</a>'
            '<a href="https://evil.net/x">evil</a><script src="/app.js"></script>'),
        "https://ex.com/a": ("text/html", "<p>leaf</p>"),
        "https://ex.com/b": ("text/html", "<p>leaf</p>"),
        "https://ex.com/app.js": ("application/javascript", 'fetch("/api/data")'),
        "https://ex.com/api/data": ("application/json", "{}"),
    })
    result = _run(["https://ex.com/"], fetch, IN_SCOPE, CrawlLimits(max_depth=5))
    assert "https://ex.com/a" in result.urls
    assert "https://ex.com/api/data" in result.urls
    assert result.out_of_scope_skipped == 1  # evil.net rejected before fetch
    assert not any("evil.net" in c for c in calls)
    assert result.stopped_reason == "frontier_empty"


def test_cycles_are_not_refetched() -> None:
    fetch, calls = _site({
        "https://ex.com/a": ("text/html", '<a href="/b">b</a><a href="/a">self</a>'),
        "https://ex.com/b": ("text/html", '<a href="/a">back</a><a href="/b">self</a>'),
    })
    result = _run(["https://ex.com/a"], fetch, IN_SCOPE, CrawlLimits(max_depth=10))
    # Each page fetched exactly once despite the a<->b cycle and self-links.
    assert sorted(calls) == ["https://ex.com/a", "https://ex.com/b"]
    assert result.requests_made == 2


def test_depth_limit_records_but_does_not_fetch_beyond() -> None:
    fetch, calls = _site({
        "https://ex.com/0": ("text/html", '<a href="/1">1</a>'),
        "https://ex.com/1": ("text/html", '<a href="/2">2</a>'),
        "https://ex.com/2": ("text/html", '<a href="/3">3</a>'),
        "https://ex.com/3": ("text/html", "<p>leaf</p>"),
    })
    result = _run(["https://ex.com/0"], fetch, IN_SCOPE, CrawlLimits(max_depth=1))
    # depth 0 and 1 fetched; /2 is recorded (discovered at depth 2) but never fetched.
    assert set(calls) == {"https://ex.com/0", "https://ex.com/1"}
    assert "https://ex.com/2" in result.urls
    assert "https://ex.com/3" not in result.urls


def test_request_budget_stops_crawl() -> None:
    pages = {
        f"https://ex.com/{i}": ("text/html", f'<a href="/{i + 1}">next</a>')
        for i in range(50)
    }
    fetch, calls = _site(pages)
    result = _run(
        ["https://ex.com/0"], fetch, IN_SCOPE, CrawlLimits(max_depth=100, max_requests=10)
    )
    assert result.requests_made == 10
    assert result.stopped_reason == "request_budget"
    assert len(calls) == 10


def test_host_cap_limits_distinct_hosts() -> None:
    fetch, _ = _site({
        "https://ex.com/": ("text/html", '<a href="https://api.ex.com/x">api</a>'),
        "https://api.ex.com/x": ("text/html", "<p>leaf</p>"),
    })
    # max_hosts=1 → the second host is recorded but not crawled.
    result = _run(["https://ex.com/"], fetch, IN_SCOPE, CrawlLimits(max_depth=5, max_hosts=1))
    assert "https://api.ex.com/x" in result.urls
    assert result.hosts_seen == {"ex.com"}


def test_time_budget_stops_crawl() -> None:
    pages = {f"https://ex.com/{i}": ("text/html", f'<a href="/{i + 1}">n</a>') for i in range(50)}
    fetch, _ = _site(pages)
    # First clock() sets the deadline (0 + budget); the next check is past it.
    values = iter([0.0, 999.0, 999.0, 999.0])
    result = _run(
        ["https://ex.com/0"], fetch, IN_SCOPE,
        CrawlLimits(max_depth=100, time_budget_seconds=5.0), clock=lambda: next(values),
    )
    assert result.stopped_reason == "time_budget"


def test_openapi_and_graphql_captured() -> None:
    fetch, _ = _site({
        "https://ex.com/openapi.json": ("application/json",
            '{"openapi":"3.0.0","servers":[{"url":"https://api.ex.com"}],"paths":{"/p":{"get":{}}}}'),
        "https://ex.com/graphql": ("text/html", "<p>graphql playground</p>"),
    })
    result = _run(["https://ex.com/openapi.json", "https://ex.com/graphql"], fetch, IN_SCOPE)
    assert ("GET", "https://api.ex.com/p") in {(e.method, e.endpoint) for e in result.api_endpoints}
    assert "https://ex.com/graphql" in result.graphql_endpoints


def test_malformed_and_unfetchable_seeds_are_safe() -> None:
    fetch, _ = _site({})  # every fetch returns None
    result = _run(["https://ex.com/gone", "not a url"], fetch, IN_SCOPE)
    assert result.stopped_reason == "frontier_empty"
    assert result.api_endpoints == []
