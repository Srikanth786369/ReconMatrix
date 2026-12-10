"""robots.txt / sitemap.xml intelligence plugin (stage EXPOSURE_DISCOVERY).

For every live host it fetches and *parses* robots.txt and sitemap.xml (following sitemap
indexes one level), turning them into intelligence: the paths a site hides from crawlers
become interesting findings, and every server-advertised sitemap URL becomes a scoped,
classified entry in the URL inventory (so admin/login/api sitemap URLs flow into the
report and the next-stage target files). Writes ``robots_analysis.json`` /
``sitemap_analysis.json`` alongside the other workspace exports.

No external binary; in-process fetching via the shared HTTP client. Every discovered host
is scope-checked before it is recorded — a sitemap listing an out-of-scope domain is
dropped, never scanned.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
from collections.abc import Iterable, Iterator
from typing import Any
from urllib.parse import urlsplit

from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.application.services import http_client
from reconmatrix.application.services.classifier import classify_url
from reconmatrix.application.services.normalizer import normalize_url
from reconmatrix.application.services.robots_sitemap import parse_robots, parse_sitemap
from reconmatrix.application.services.scope_matcher import ScopeMatcher
from reconmatrix.core.domain.finding import InterestingFinding
from reconmatrix.core.domain.url import URL
from reconmatrix.core.enums import FindingType, PipelineStage, URLCategory

_MAX_HOSTS = 20
_MAX_CONCURRENT = 8
_MAX_SITEMAPS_PER_HOST = 10
_MAX_URLS_PER_HOST = 500
_MAX_MAP_BYTES = 5_000_000
_FETCH_TIMEOUT = 10


class RobotsSitemapPlugin(Plugin[dict[str, Any]]):
    name = "robots-sitemap"
    stage = PipelineStage.EXPOSURE_DISCOVERY
    requires_binary = None
    timeout_seconds = 90
    max_retries = 0
    weight = 2

    def _hosts(self, ctx: ScanContext) -> list[str]:
        return [h.url for h in ctx.repos.hosts.list_all() if h.is_live][:_MAX_HOSTS]

    def skip_reason(self, ctx: ScanContext) -> str:
        return 'no live hosts to fetch robots.txt/sitemap from (httpx detected none)'

    def prepare(self, ctx: ScanContext) -> Command | None:
        if not self._hosts(ctx):
            return None
        return Command(plugin_name=self.name, argv=[])

    async def run(self, command: Command, ctx: ScanContext) -> RawOutput:
        log_path = ctx.workspace.raw_log_path(self.name)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        semaphore = asyncio.Semaphore(_MAX_CONCURRENT)

        async def _one(host_url: str) -> dict[str, Any]:
            async with semaphore:
                return await asyncio.to_thread(self._process, host_url)

        records = await asyncio.gather(*(_one(h) for h in self._hosts(ctx)))

        line_count = 0
        with log_path.open("w") as out:
            for record in records:
                out.write(json.dumps(record) + "\n")
                line_count += 1
        return RawOutput(
            plugin_name=self.name,
            log_path=log_path,
            exit_code=0,
            duration_seconds=0.0,
            line_count=line_count,
        )

    def _process(self, host_url: str) -> dict[str, Any]:
        root = host_url.rstrip("/")
        robots_text = http_client.fetch_text(root + "/robots.txt", timeout=float(_FETCH_TIMEOUT))
        robots = parse_robots(robots_text) if robots_text else None

        sitemap_queue = list(robots.sitemaps) if robots else []
        if root + "/sitemap.xml" not in sitemap_queue:
            sitemap_queue.append(root + "/sitemap.xml")

        locs: list[str] = []
        seen: set[str] = set()
        fetched = 0
        while sitemap_queue and fetched < _MAX_SITEMAPS_PER_HOST:
            sitemap_url = sitemap_queue.pop(0)
            if sitemap_url in seen:
                continue
            seen.add(sitemap_url)
            fetched += 1
            xml = http_client.fetch_text(
                sitemap_url, timeout=float(_FETCH_TIMEOUT), max_bytes=_MAX_MAP_BYTES
            )
            if not xml:
                continue
            entries, nested = parse_sitemap(xml)
            locs.extend(entry.loc for entry in entries)
            for nested_url in nested:
                if nested_url not in seen and len(sitemap_queue) < _MAX_SITEMAPS_PER_HOST:
                    sitemap_queue.append(nested_url)

        robots_dict = (
            {
                "disallow": robots.disallow,
                "allow": robots.allow,
                "sitemaps": robots.sitemaps,
                "interesting": robots.interesting,
            }
            if robots
            else {"disallow": [], "allow": [], "sitemaps": [], "interesting": []}
        )
        return {
            "host": host_url,
            "robots": robots_dict,
            "sitemap_urls": list(dict.fromkeys(locs))[:_MAX_URLS_PER_HOST],
        }

    def parse(self, raw: RawOutput) -> Iterator[dict[str, Any]]:
        if not raw.log_path.exists():
            return
        with raw.log_path.open() as handle:
            for line in handle:
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    record = json.loads(stripped)
                except json.JSONDecodeError:
                    continue
                if record.get("host"):
                    yield record

    def report(self, parsed: Iterable[dict[str, Any]], ctx: ScanContext) -> int:
        scope = ScopeMatcher(ctx.target.scope)
        robots_out: dict[str, Any] = {}
        sitemap_out: dict[str, list[str]] = {}
        count = 0
        for record in parsed:
            host = str(record["host"])
            robots = record.get("robots") or {}
            robots_out[host] = robots
            root = host.rstrip("/")

            for path in robots.get("interesting") or []:
                full = root + path if str(path).startswith("/") else str(path)
                self._ingest(ctx, scope, full, note="disallowed in robots.txt")

            locs = record.get("sitemap_urls") or []
            sitemap_out[host] = [str(loc) for loc in locs]
            for loc in locs:
                self._ingest(ctx, scope, str(loc), note=None)
            count += 1

        ctx.workspace.export_path("robots_analysis.json").write_text(
            json.dumps(robots_out, indent=2, sort_keys=True) + "\n"
        )
        ctx.workspace.export_path("sitemap_analysis.json").write_text(
            json.dumps(sitemap_out, indent=2, sort_keys=True) + "\n"
        )
        return count

    def _ingest(
        self, ctx: ScanContext, scope: ScopeMatcher, raw_url: str, *, note: str | None
    ) -> None:
        """Scope-check, classify, and record a discovered URL; emit a finding when ``note``
        is set (i.e. the URL came from a robots Disallow rule)."""
        normalized: str | None = None
        with contextlib.suppress(ValueError):
            normalized = normalize_url(raw_url)
        if normalized is None:
            return
        hostname = urlsplit(normalized).hostname
        if not hostname or not scope.is_in_scope(hostname):
            return
        url = URL.from_raw(raw_url, normalized, self.name)
        url.categories = classify_url(url)
        ctx.repos.urls.upsert(url)
        if note is not None:
            ctx.repos.findings.add(
                InterestingFinding(
                    finding_type=_finding_type_for(url.categories),
                    url=normalized,
                    evidence=normalized,
                    note=note,
                    source_plugin=self.name,
                )
            )


def _finding_type_for(categories: set[URLCategory]) -> FindingType:
    if URLCategory.ADMIN in categories:
        return FindingType.ADMIN_PANEL
    if URLCategory.LOGIN in categories or URLCategory.AUTH in categories:
        return FindingType.LOGIN_PAGE
    return FindingType.HIDDEN_FILE
