"""Recursive asset-discovery plugin — wires the bounded crawler engine
(:mod:`reconmatrix.application.services.crawler`) to the shared HTTP client and the scan's
repositories.

Seeds from in-scope live hosts, collected URLs, and known spec paths, then follows in-scope
references (HTML/JS/CSS/XML/JSON/source-maps/OpenAPI) within the configured depth, request,
host, size, and time budgets. Newly-discovered in-scope URLs are stored through the
scope-enforcing URL repository (so they are probed/reported/exported like any other), and
OpenAPI/GraphQL/WebSocket endpoints are stored in the normalized API-endpoint table. Every
limit is bounded and the crawl keeps partial results on timeout, so it terminates
predictably.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from urllib.parse import urlsplit

from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.application.services import crawler, http_client
from reconmatrix.application.services.normalizer import normalize_url
from reconmatrix.application.services.scope_matcher import ScopeMatcher
from reconmatrix.core.domain.api_endpoint import ApiEndpoint
from reconmatrix.core.domain.url import URL
from reconmatrix.core.enums import PipelineStage

# Well-known spec/endpoint paths probed as extra seeds (read-only GET), per in-scope host.
_SPEC_SEED_PATHS = (
    "/openapi.json",
    "/swagger.json",
    "/swagger/v1/swagger.json",
    "/api-docs",
    "/v2/api-docs",
    "/.well-known/openapi.json",
    "/graphql",
    "/api/graphql",
)
_MAX_SEEDS = 600


@dataclass(slots=True)
class _Discovered:
    urls: list[crawler.DiscoveredUrl]
    apis: list[ApiEndpoint]


class RecursiveCrawlPlugin(Plugin[object]):
    name = "recursive-crawl"
    stage = PipelineStage.RECURSIVE_DISCOVERY
    requires_binary = None
    timeout_seconds = 600
    max_retries = 0
    weight = 2  # network-heavy fan-out; throttle against lighter plugins

    def __init__(self) -> None:
        self._result: crawler.CrawlResult | None = None
        self._apis: list[ApiEndpoint] = []

    def prepare(self, ctx: ScanContext) -> Command | None:
        if ctx.config and not ctx.config.crawl.enabled:
            return None
        if not self._seeds(ctx):
            return None
        return Command(plugin_name=self.name, argv=["recursive-crawl"])

    async def run(self, command: Command, ctx: ScanContext) -> RawOutput:
        log_path = ctx.workspace.raw_log_path(self.name)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        cfg = ctx.config.crawl if ctx.config else None
        mult = ctx.config.mode_profile.timeout_multiplier if ctx.config else 1.0

        limits = crawler.CrawlLimits(
            max_depth=cfg.max_depth if cfg else 2,
            max_requests=round((cfg.max_requests if cfg else 400) * mult),
            max_hosts=cfg.max_hosts if cfg else 25,
            concurrency=cfg.concurrency if cfg else 6,
            time_budget_seconds=(cfg.time_budget_seconds if cfg else 180) * mult,
            fetch_specs=cfg.fetch_specs if cfg else True,
        )
        max_bytes = cfg.max_response_bytes if cfg else 1_500_000
        per_timeout = cfg.per_request_timeout if cfg else 8.0
        matcher = ScopeMatcher(ctx.target.scope)

        async def fetch(url: str) -> crawler.FetchedAsset | None:
            response = await asyncio.to_thread(
                http_client.fetch, url, timeout=per_timeout, max_bytes=max_bytes, retries=0
            )
            if response is None:
                return None
            return crawler.FetchedAsset(
                url=response.url,
                status=response.status,
                content_type=response.content_type,
                body=response.body,
            )

        result = await crawler.crawl(self._seeds(ctx), fetch, matcher.is_in_scope, limits)

        # Persist to a log line-count so the summary is honest; the real output goes to the
        # DB in report() via the parsed _Discovered carried on the instance.
        apis = _result_to_apis(result, matcher)
        with log_path.open("w") as out:
            out.write(f"discovered_urls={len(result.urls)}\n")
            out.write(f"api_endpoints={len(apis)}\n")
            out.write(f"requests={result.requests_made}\n")
            out.write(f"stopped={result.stopped_reason}\n")
        raw = RawOutput(
            plugin_name=self.name,
            log_path=log_path,
            exit_code=0,
            duration_seconds=0.0,
            line_count=len(result.urls),
        )
        notes = [f"crawled {result.requests_made} requests, stopped: {result.stopped_reason}"]
        if result.out_of_scope_skipped:
            notes.append(f"{result.out_of_scope_skipped} out-of-scope refs skipped")
        raw.note = "; ".join(notes)
        self._result = result
        self._apis = apis
        return raw

    def parse(self, raw: RawOutput) -> Iterator[object]:
        # The heavy objects are carried on the instance (set in run) rather than re-read from
        # the log, since they don't serialise to text usefully; yield nothing here.
        return iter(())

    def report(self, parsed: Iterable[object], ctx: ScanContext) -> int:
        if self._result is None:
            return 0
        count = 0
        for discovered in self._result.urls.values():
            url = _to_url(discovered.url, self.name)
            if url is not None and ctx.repos.urls.upsert(url) is not None:
                count += 1
        for api in self._apis:
            ctx.repos.api_endpoints.upsert(api)
        return count

    def _seeds(self, ctx: ScanContext) -> list[str]:
        seeds: list[str] = []
        seen: set[str] = set()

        def add(url: str) -> None:
            normalized = _norm(url)
            if normalized and normalized not in seen:
                seen.add(normalized)
                seeds.append(normalized)

        for host in ctx.repos.hosts.list_all():
            if host.is_live:
                add(host.url)
        for url in ctx.repos.urls.list_all():
            add(url.normalized_url)
        # Well-known spec/GraphQL paths on each in-scope live host origin.
        if not ctx.config or ctx.config.crawl.fetch_specs:
            origins = {_origin(h.url) for h in ctx.repos.hosts.list_all() if h.is_live}
            for origin in origins:
                for path in _SPEC_SEED_PATHS:
                    add(origin + path)
        return seeds[:_MAX_SEEDS]


def _norm(url: str) -> str | None:
    try:
        return normalize_url(url)
    except ValueError:
        return None


def _origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


def _to_url(normalized: str, source: str) -> URL | None:
    try:
        return URL.from_raw(normalized, normalized, source)
    except Exception:  # noqa: BLE001 - a malformed candidate is simply skipped
        return None


def _result_to_apis(result: crawler.CrawlResult, matcher: ScopeMatcher) -> list[ApiEndpoint]:
    apis: list[ApiEndpoint] = []
    for spec in result.api_endpoints:
        host = urlsplit(spec.endpoint).hostname or ""
        if host and not matcher.is_in_scope(host):
            continue
        apis.append(
            ApiEndpoint(
                endpoint=spec.endpoint,
                host=host,
                method=spec.method,
                api_type=spec.api_type,
                parameters=list(spec.parameters),
                auth_indicator=spec.auth_indicator,
                spec_version=spec.spec_version,
                source=f"crawler:{spec.api_type.lower()}",
                source_url=spec.source_url,
                validation="candidate",
                in_scope=True,
                confidence=85,
            )
        )
    for gql in sorted(result.graphql_endpoints):
        host = urlsplit(gql).hostname or ""
        apis.append(
            ApiEndpoint(
                endpoint=gql,
                host=host,
                method="POST",
                api_type="GraphQL",
                source="crawler:graphql",
                source_url=gql,
                validation="candidate",
                in_scope=True,
                confidence=70,
            )
        )
    return apis
