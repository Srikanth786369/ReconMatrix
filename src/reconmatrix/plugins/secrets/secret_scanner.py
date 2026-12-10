"""Secret scanner (stage SECRET_SCANNING) — the TruffleHog/Gitleaks-style engine.

Fetches the collected JavaScript bodies (bounded) and reads the already-stored live-host
response headers, runs them through the ``secret_scanner`` ruleset, and records every
credential-shaped string in the ``secret`` table with a type, a **masked** value, a
severity, a confidence, and a line number. The raw secret is hashed for dedup and then
discarded — it is never persisted or displayed. Recon lead only: nothing is validated
against the provider.

No external binary: JS bodies are fetched in-process (bounded concurrency, capped body
size) with the stdlib, the same pattern as the js-endpoints plugin. Scanning the headers
requires no fetch at all.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Iterable, Iterator

from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.application.services import http_client
from reconmatrix.application.services.secret_scanner import context_snippet, scan_secrets
from reconmatrix.core.domain.finding import InterestingFinding
from reconmatrix.core.domain.secret import Secret
from reconmatrix.core.enums import FindingType, PipelineStage

_DEFAULT_MAX_JS_FILES = 80
_MAX_CONCURRENT_FETCHES = 10
_MAX_BODY_BYTES = 2_000_000
_FETCH_TIMEOUT_SECONDS = 10
_CRITICAL_SEVERITIES = frozenset({"critical", "high"})


class SecretScannerPlugin(Plugin[Secret]):
    name = "secret-scanner"
    stage = PipelineStage.SECRET_SCANNING
    requires_binary = None
    timeout_seconds = 90
    max_retries = 0

    def _enabled(self, ctx: ScanContext) -> bool:
        cfg = getattr(ctx.config, "secrets", None)
        return bool(cfg.enabled) if cfg is not None else True

    def _js_urls(self, ctx: ScanContext) -> list[str]:
        cfg = getattr(ctx.config, "secrets", None)
        limit = cfg.max_js_files if cfg is not None else _DEFAULT_MAX_JS_FILES
        return [
            u.raw_url
            for u in ctx.repos.urls.list_all()
            if u.path.lower().endswith((".js", ".mjs"))
        ][:limit]

    def prepare(self, ctx: ScanContext) -> Command | None:
        if not self._enabled(ctx):
            return None
        if not self._js_urls(ctx) and not ctx.repos.hosts.list_all():
            return None
        return Command(plugin_name=self.name, argv=[])

    async def run(self, command: Command, ctx: ScanContext) -> RawOutput:
        log_path = ctx.workspace.raw_log_path(self.name)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        cfg = getattr(ctx.config, "secrets", None)
        scan_headers = cfg.scan_headers if cfg is not None else True

        # (source_label, text) blobs to scan: JS bodies (fetched) + host headers (stored).
        blobs: list[tuple[str, str]] = []
        if scan_headers:
            for host in ctx.repos.hosts.list_all():
                if host.headers:
                    header_text = "\n".join(f"{k}: {v}" for k, v in host.headers.items())
                    blobs.append((f"header:{host.url}", header_text))

        js_urls = self._js_urls(ctx)
        semaphore = asyncio.Semaphore(_MAX_CONCURRENT_FETCHES)

        async def _get(url: str) -> tuple[str, str] | None:
            async with semaphore:
                text = await asyncio.to_thread(
                    http_client.fetch_text,
                    url,
                    timeout=float(_FETCH_TIMEOUT_SECONDS),
                    max_bytes=_MAX_BODY_BYTES,
                )
            return (url, text) if text is not None else None

        for item in await asyncio.gather(*(_get(url) for url in js_urls)):
            if item is not None:
                blobs.append(item)

        line_count = 0
        with log_path.open("w") as out:
            for source, text in blobs:
                for match in scan_secrets(text):
                    out.write(
                        json.dumps(
                            {
                                "secret_type": match.secret_type,
                                "masked_value": match.masked,
                                "value_hash": match.value_hash,
                                "confidence": match.confidence,
                                "severity": match.severity,
                                "source": source,
                                "line_number": match.line,
                                # Surrounding code with the raw secret redacted — context for
                                # the viewer, raw value never persisted.
                                "snippet": context_snippet(text, match.value, match.line),
                            }
                        )
                        + "\n"
                    )
                    line_count += 1

        # Scanning always "succeeds" — finding no secrets is a valid, common result, and a
        # failed JS fetch just contributes no text (headers still scanned). Nothing here is
        # a network-outage signal worth failing/retrying on.
        return RawOutput(
            plugin_name=self.name,
            log_path=log_path,
            exit_code=0,
            duration_seconds=0.0,
            line_count=line_count,
        )

    def parse(self, raw: RawOutput) -> Iterator[Secret]:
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
                if not data.get("value_hash") or not data.get("secret_type"):
                    continue
                yield Secret(
                    secret_type=data["secret_type"],
                    masked_value=data.get("masked_value", ""),
                    value_hash=data["value_hash"],
                    confidence=int(data.get("confidence") or 0),
                    severity=data.get("severity", "medium"),
                    source=data.get("source", ""),
                    line_number=data.get("line_number"),
                    snippet=data.get("snippet"),
                    source_plugin=self.name,
                )

    def report(self, parsed: Iterable[Secret], ctx: ScanContext) -> int:
        count = 0
        for secret in parsed:
            ctx.repos.secrets.upsert(secret)
            # High-severity secrets also join the interesting-findings feed as leads.
            if secret.severity in _CRITICAL_SEVERITIES:
                ctx.repos.findings.add(
                    InterestingFinding(
                        finding_type=FindingType.CONFIG_EXPOSURE,
                        url=None,
                        evidence=f"{secret.secret_type}: {secret.masked_value}",
                        note=f"{secret.severity} · {secret.source}",
                        source_plugin=self.name,
                    )
                )
            count += 1
        return count
