"""Adaptive / recursive directory discovery (stage ADAPTIVE_DIRECTORY_DISCOVERY).

Where feroxbuster brute-forces a wordlist, this plugin probes *smartly*:

* **Recursive expansion** — it takes the directories that actually resolved (from
  feroxbuster and URL collection) and, for the interesting ones, probes their high-value
  children (``/admin`` -> ``/admin/login``, ``/admin/backup`` …), recursing only into
  children that themselves resolve. It never blind-walks a wordlist.
* **Context-aware paths** — it detects the stack from the technology/CMS results and probes
  framework-specific paths (Laravel ``/telescope``, Spring ``/actuator`` …).

Each host is calibrated with a soft-404 baseline (a random path) so single-page-app
catch-all 200s don't false-positive. No external binary — probing is in-process via the
shared HTTP client, bounded by concurrency and a hard total-request ceiling. Read-only
recon: it checks for a path's existence, never retrieves or acts on its contents.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
from collections import defaultdict
from collections.abc import Iterable, Iterator
from urllib.parse import urlsplit

from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.application.services import http_client
from reconmatrix.application.services.directory_expansion import (
    detect_frameworks,
    expand_children,
    framework_paths,
    is_expandable,
)
from reconmatrix.application.services.normalizer import normalize_url
from reconmatrix.core.enums import PipelineStage
from reconmatrix.infrastructure.persistence.repositories.directory_repo import DirectoryEntry

_DEFAULT_MAX_HOSTS = 15
_DEFAULT_MAX_PROBES = 800
_DEFAULT_RECURSION_DEPTH = 2
_MAX_CONCURRENT_PROBES = 12
_PROBE_TIMEOUT_SECONDS = 8
_MAX_BODY_BYTES = 8192
_BASELINE_PATH = "/reconmatrix-nonexistent-b7f3a9c2/"
_MIN_LENGTH_DELTA = 32  # bytes: how different a 200 must be from a catch-all baseline

_HIT_REDIRECTS = frozenset({301, 302, 307, 308})
_HIT_AUTH = frozenset({401, 403})
_HIT_OK = frozenset({200, 201, 202, 204})


class _Probe:
    __slots__ = ("status", "length", "location")

    def __init__(self, status: int, length: int, location: str) -> None:
        self.status = status
        self.length = length
        self.location = location


def _content_length(response: http_client.HttpResponse) -> int:
    raw = response.headers.get("content-length")
    if raw is not None:
        with contextlib.suppress(ValueError):
            return int(raw)
    return len(response.body)


def _probe(url: str) -> _Probe | None:
    """GET ``url``; return its status/length/redirect-location, or None on network error."""
    response = http_client.fetch(
        url, timeout=float(_PROBE_TIMEOUT_SECONDS), max_bytes=_MAX_BODY_BYTES
    )
    if response is None:
        return None
    return _Probe(response.status, _content_length(response), response.headers.get("location", ""))


def _is_hit(probe: _Probe, baseline: _Probe | None) -> bool:
    """Decide whether a probed path is a real resource, calibrated against the host's
    soft-404 baseline so a catch-all 200 host doesn't turn every path into a hit."""
    if probe.status == 404:
        return False
    if probe.status in _HIT_AUTH:
        return True
    if probe.status in _HIT_REDIRECTS:
        # A redirect that matches the baseline's catch-all redirect is not a real resource.
        catchall_redirect = (
            baseline is not None
            and baseline.status in _HIT_REDIRECTS
            and baseline.location == probe.location
        )
        return not catchall_redirect
    if probe.status in _HIT_OK:
        if baseline and baseline.status in _HIT_OK:
            return abs(baseline.length - probe.length) > _MIN_LENGTH_DELTA
        return True
    return False  # 5xx and anything else: not a confirmed directory


class AdaptiveDirectoryDiscoveryPlugin(Plugin[DirectoryEntry]):
    name = "adaptive-directories"
    stage = PipelineStage.ADAPTIVE_DIRECTORY_DISCOVERY
    requires_binary = None
    timeout_seconds = 150
    max_retries = 0
    weight = 2

    def _cfg(self, ctx: ScanContext) -> tuple[bool, int, int, int]:
        cfg = getattr(ctx.config, "adaptive_directories", None)
        if cfg is None:
            return True, _DEFAULT_MAX_HOSTS, _DEFAULT_MAX_PROBES, _DEFAULT_RECURSION_DEPTH
        return cfg.enabled, cfg.max_hosts, cfg.max_probes, cfg.recursion_depth

    def prepare(self, ctx: ScanContext) -> Command | None:
        enabled, _, _, _ = self._cfg(ctx)
        if not enabled:
            return None
        if not [h for h in ctx.repos.hosts.list_all() if h.is_live]:
            return None
        return Command(plugin_name=self.name, argv=[])

    def _stack_by_host(self, ctx: ScanContext) -> dict[str, set[str]]:
        names: dict[str, set[str]] = defaultdict(set)
        for tech in ctx.repos.technologies.list_all():
            names[_hostname(tech.host_url)].add(tech.name)
        for cms in ctx.repos.cms.list_all():
            names[_hostname(cms.host_url)].add(cms.cms_name)
        return names

    def _existing_by_host(self, ctx: ScanContext) -> dict[str, set[str]]:
        paths: dict[str, set[str]] = defaultdict(set)
        for entry in ctx.repos.directories.list_all():
            paths[_hostname(entry.url)].add(urlsplit(entry.url).path or "/")
        for url in ctx.repos.urls.list_all():
            paths[_hostname(url.normalized_url)].add(url.path or "/")
        return paths

    async def run(self, command: Command, ctx: ScanContext) -> RawOutput:
        log_path = ctx.workspace.raw_log_path(self.name)
        log_path.parent.mkdir(parents=True, exist_ok=True)

        _, max_hosts, max_probes, recursion_depth = self._cfg(ctx)
        hosts = [h for h in ctx.repos.hosts.list_all() if h.is_live][:max_hosts]
        stack_by_host = self._stack_by_host(ctx)
        existing_by_host = self._existing_by_host(ctx)

        semaphore = asyncio.Semaphore(_MAX_CONCURRENT_PROBES)
        budget = [max_probes]  # shared, mutated synchronously between awaits

        async def _aprobe(url: str) -> _Probe | None:
            async with semaphore:
                return await asyncio.to_thread(_probe, url)

        async def _probe_host(host_url: str) -> list[dict[str, object]]:
            root = host_url.rstrip("/")
            hostname = _hostname(host_url)
            frameworks = detect_frameworks(stack_by_host.get(hostname, set()))
            existing = existing_by_host.get(hostname, set())

            baseline = await _aprobe(root + _BASELINE_PATH)
            seen: set[str] = set(existing)
            hits: list[dict[str, object]] = []

            level: set[str] = set(framework_paths(frameworks))
            for path in existing:
                if is_expandable(path):
                    level.update(expand_children(path))

            depth = 1
            while level and depth <= recursion_depth:
                batch = [p for p in sorted(level) if p not in seen]
                seen.update(batch)
                if budget[0] <= 0:
                    break
                batch = batch[: budget[0]]
                budget[0] -= len(batch)

                results = await asyncio.gather(*(_aprobe(root + p) for p in batch))
                next_level: set[str] = set()
                for path, probe in zip(batch, results, strict=True):
                    if probe is None or not _is_hit(probe, baseline):
                        continue
                    hits.append(
                        {"url": root + path, "status": probe.status, "length": probe.length}
                    )
                    if is_expandable(path):
                        next_level.update(expand_children(path))
                level = next_level
                depth += 1
            return hits

        host_hits = await asyncio.gather(*(_probe_host(h.url) for h in hosts))

        line_count = 0
        with log_path.open("w") as out:
            for hits in host_hits:
                for hit in hits:
                    out.write(json.dumps(hit) + "\n")
                    line_count += 1
        return RawOutput(
            plugin_name=self.name,
            log_path=log_path,
            exit_code=0,
            duration_seconds=0.0,
            line_count=line_count,
        )

    def parse(self, raw: RawOutput) -> Iterator[DirectoryEntry]:
        if not raw.log_path.exists():
            return
        with raw.log_path.open() as handle:
            for line in handle:
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    data = json.loads(stripped)
                except json.JSONDecodeError:
                    continue
                url = data.get("url")
                if not url:
                    continue
                with contextlib.suppress(ValueError):
                    url = normalize_url(str(url))
                yield DirectoryEntry(
                    url=str(url),
                    status_code=data.get("status"),
                    content_length=data.get("length"),
                    source_plugin=self.name,
                )

    def report(self, parsed: Iterable[DirectoryEntry], ctx: ScanContext) -> int:
        count = 0
        for entry in parsed:
            ctx.repos.directories.upsert(entry)
            count += 1
        return count


def _hostname(url: str) -> str:
    return urlsplit(url).hostname or ""
