"""Source-map intelligence (stage JAVASCRIPT_DISCOVERY, alongside js-endpoints).

For every collected JS file, looks for a reachable ``*.map``, parses it, and recovers the
original pre-minification sources from ``sourcesContent``. Those recovered sources are run
through the SAME secret and AST-endpoint extractors used elsewhere, so any endpoints or
hard-coded secrets that only exist in the original code surface in the normal
secrets/API/JS reporting — deduplicated with everything else.

No external binary; in-process fetching via the shared HTTP client (cheapest path first:
try ``<js>.map`` before fetching the JS body to read its ``sourceMappingURL``). A left-open
production source map is itself a mild exposure, so each one is also recorded as a finding.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Iterable, Iterator
from typing import Any

from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.application.services import http_client
from reconmatrix.application.services.js_ast import extract_from_ast
from reconmatrix.application.services.secret_scanner import scan_secrets
from reconmatrix.application.services.sourcemap import parse_source_map, sourcemap_url
from reconmatrix.core.domain.finding import InterestingFinding
from reconmatrix.core.domain.javascript_endpoint import JavascriptEndpoint
from reconmatrix.core.domain.secret import Secret
from reconmatrix.core.enums import FindingType, PipelineStage

_MAX_FILES = 40
_MAX_CONCURRENT = 8
_MAX_MAP_BYTES = 5_000_000
_MAX_SOURCES_PER_MAP = 200
_FETCH_TIMEOUT = 12


def _analyze(
    map_url: str, contents: list[str]
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Scan recovered original sources for secrets + endpoints."""
    secrets: list[dict[str, Any]] = []
    endpoints: list[dict[str, str]] = []
    for content in contents[:_MAX_SOURCES_PER_MAP]:
        for match in scan_secrets(content):
            secrets.append(
                {
                    "secret_type": match.secret_type,
                    "masked_value": match.masked,
                    "value_hash": match.value_hash,
                    "confidence": match.confidence,
                    "severity": match.severity,
                    "source": map_url,
                }
            )
        for category, value in extract_from_ast(content) or []:
            endpoints.append({"category": category, "endpoint": value})
    return secrets, endpoints


class SourceMapIntelPlugin(Plugin[dict[str, Any]]):
    name = "sourcemap-intel"
    stage = PipelineStage.JAVASCRIPT_DISCOVERY
    requires_binary = None
    timeout_seconds = 120
    max_retries = 0
    weight = 2

    def _js_urls(self, ctx: ScanContext) -> list[str]:
        return [
            u.raw_url
            for u in ctx.repos.urls.list_all()
            if u.path.lower().endswith((".js", ".mjs"))
        ][:_MAX_FILES]

    def prepare(self, ctx: ScanContext) -> Command | None:
        if not self._js_urls(ctx):
            return None
        return Command(plugin_name=self.name, argv=[])

    async def run(self, command: Command, ctx: ScanContext) -> RawOutput:
        log_path = ctx.workspace.raw_log_path(self.name)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        semaphore = asyncio.Semaphore(_MAX_CONCURRENT)

        async def _one(js_url: str) -> dict[str, Any] | None:
            async with semaphore:
                return await asyncio.to_thread(self._process, js_url)

        results = await asyncio.gather(*(_one(url) for url in self._js_urls(ctx)))

        line_count = 0
        with log_path.open("w") as out:
            for record in results:
                if record is None:
                    continue
                out.write(json.dumps(record) + "\n")
                line_count += 1
        return RawOutput(
            plugin_name=self.name,
            log_path=log_path,
            exit_code=0,
            duration_seconds=0.0,
            line_count=line_count,
        )

    def _process(self, js_url: str) -> dict[str, Any] | None:
        # Cheapest path first: the conventional "<js>.map" before fetching the JS body.
        map_url = js_url + ".map"
        map_text = http_client.fetch_text(
            map_url, timeout=float(_FETCH_TIMEOUT), max_bytes=_MAX_MAP_BYTES
        )
        if map_text is None:
            body = http_client.fetch_text(js_url, timeout=float(_FETCH_TIMEOUT))
            resolved = sourcemap_url(js_url, body) if body else None
            if resolved is None:
                return None
            map_url = resolved
            map_text = http_client.fetch_text(
                map_url, timeout=float(_FETCH_TIMEOUT), max_bytes=_MAX_MAP_BYTES
            )
        if map_text is None:
            return None
        source_map = parse_source_map(map_text)
        if source_map is None:
            return None
        secrets, endpoints = _analyze(map_url, source_map.contents)
        return {
            "map_url": map_url,
            "js_url": js_url,
            "source_count": len(source_map.sources),
            "secrets": secrets,
            "endpoints": endpoints,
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
                if record.get("map_url"):
                    yield record

    def report(self, parsed: Iterable[dict[str, Any]], ctx: ScanContext) -> int:
        count = 0
        for record in parsed:
            map_url = str(record["map_url"])
            source_count = int(record.get("source_count") or 0)
            ctx.repos.findings.add(
                InterestingFinding(
                    finding_type=FindingType.SENSITIVE_FILE,
                    url=map_url,
                    evidence=map_url,
                    note=f"source map exposed · {source_count} original sources recovered",
                    source_plugin=self.name,
                )
            )
            for secret in record.get("secrets") or []:
                ctx.repos.secrets.upsert(
                    Secret(
                        secret_type=str(secret.get("secret_type")),
                        masked_value=str(secret.get("masked_value", "")),
                        value_hash=str(secret.get("value_hash")),
                        confidence=int(secret.get("confidence") or 0),
                        severity=str(secret.get("severity", "medium")),
                        source=str(secret.get("source", map_url)),
                        source_plugin=self.name,
                    )
                )
            for endpoint in record.get("endpoints") or []:
                ctx.repos.js_endpoints.upsert(
                    JavascriptEndpoint(
                        source_url=map_url,
                        endpoint=str(endpoint.get("endpoint")),
                        category=str(endpoint.get("category")),
                    )
                )
            count += 1
        return count
