"""crt.sh — certificate-transparency log lookup.

Not a subprocess tool, so this plugin overrides ``run()`` entirely: it makes an HTTP
request with the stdlib ``urllib`` (deliberately not the ``httpx`` PyPI package — that
name collides with the ProjectDiscovery ``httpx`` Go binary this project also shells
out to, and a venv's ``bin/httpx`` shim shadowing the real recon tool on $PATH is a
real, previously-hit bug, not a hypothetical one). The response body is still written
to the plugin's log file and wrapped in a RawOutput so the rest of the pipeline
(checkpointing, audit records) doesn't need to special-case a non-subprocess plugin.
"""

from __future__ import annotations

import asyncio
import json
import time
import urllib.error
import urllib.request
from collections.abc import Iterable, Iterator

from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.application.services.normalizer import is_valid_hostname
from reconmatrix.application.services.scope_matcher import filter_in_scope_subdomains
from reconmatrix.core.domain.subdomain import Subdomain
from reconmatrix.core.enums import PipelineStage

# crt.sh's JSON API 502/503s frequently under load. These query variants are tried in
# order: the primary wildcard query, then a lighter ``exclude=expired`` variant that puts
# less strain on crt.sh's backend (and so often succeeds when the primary times out), then
# the non-wildcard form as a last resort. The first one that returns parseable JSON wins —
# so a single flaky endpoint never permanently fails subdomain discovery.
_CRTSH_URLS = (
    "https://crt.sh/?q=%25.{domain}&output=json",
    "https://crt.sh/?q=%25.{domain}&output=json&exclude=expired",
    "https://crt.sh/?q={domain}&output=json",
)
# Statuses worth retrying (transient backend/rate-limit failures). A 4xx like 400/404 is
# permanent for this query, so we fail that endpoint fast and move to the next variant
# rather than burning the retry budget on it.
_RETRYABLE_STATUSES = frozenset({429, 500, 502, 503, 504})
_MAX_BACKOFF_SECONDS = 30
_USER_AGENT = "ReconMatrix-Recon/0.1 (+https://github.com/reconmatrix/reconmatrix-recon)"


def _fetch(url: str, timeout: float) -> tuple[int, bytes]:
    request = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


class CrtShPlugin(Plugin[Subdomain]):
    name = "crtsh"
    stage = PipelineStage.SUBDOMAIN_ENUM
    requires_binary = None
    timeout_seconds = 30
    max_retries = 2

    def skip_reason(self, ctx: ScanContext) -> str:
        roots = ctx.target.scope.root_domains
        if roots and roots[0] not in ctx.target.scope.wildcard_domains:
            return (
                "single-host scope (bare domain) — subdomain enumeration not authorized; "
                "scan *.<domain> to enable it"
            )
        return super().skip_reason(ctx)

    def prepare(self, ctx: ScanContext) -> Command | None:
        if not ctx.target.scope.root_domains:
            return None
        domain = ctx.target.scope.root_domains[0]
        if domain not in ctx.target.scope.wildcard_domains:
            return None  # single-host scope (bare domain) — subdomain enum not authorized
        return Command(plugin_name=self.name, argv=[domain])

    async def run(self, command: Command, ctx: ScanContext) -> RawOutput:
        domain = command.argv[0]
        log_path = ctx.workspace.raw_log_path(self.name)
        log_path.parent.mkdir(parents=True, exist_ok=True)

        start = time.monotonic()
        total_retries = 0
        last_status = 0
        last_error = "no crt.sh endpoint responded"

        # Respect a running soft cool-down the governor may already hold against
        # crt.sh (e.g. the sibling URLs returned 429 on an earlier scan of this host).
        governor = getattr(ctx, "rate_governor", None)
        if governor is not None:
            pre_decision = governor.decide("crt.sh")
            if pre_decision.sleep_before > 0:
                await asyncio.sleep(pre_decision.sleep_before)

        for url_template in _CRTSH_URLS:
            url = url_template.format(domain=domain)
            status, body, error, retries = await self._fetch_with_retry(url)
            total_retries += retries
            # Teach the governor: a 429/503 against crt.sh means the sibling endpoints
            # (same host, different path) will also fail — cool the host down so the
            # three-URL fallback doesn't burn attempts.
            if status and governor is not None:
                governor.record("crt.sh", status)
            if status == 200 and body is not None:
                log_path.write_bytes(body)
                return RawOutput(
                    plugin_name=self.name,
                    log_path=log_path,
                    exit_code=0,
                    duration_seconds=time.monotonic() - start,
                    line_count=1,
                    retries=total_retries,
                )
            if status:
                last_status = status
            if error:
                last_error = error

        # Every endpoint variant failed. Record why and return a non-zero exit so the run
        # is checkpointed FAILED (not SUCCESS) and retried on --resume — meanwhile the
        # sibling subdomain sources (subfinder, assetfinder, ...) are unaffected, so the
        # scan degrades gracefully rather than losing subdomain discovery entirely.
        log_path.write_text(f"crt.sh unavailable (last status {last_status}): {last_error}")
        return RawOutput(
            plugin_name=self.name,
            log_path=log_path,
            exit_code=last_status or 1,
            duration_seconds=time.monotonic() - start,
            line_count=0,
            retries=total_retries,
        )

    async def _fetch_with_retry(
        self, url: str
    ) -> tuple[int, bytes | None, str | None, int]:
        """Fetch one crt.sh URL, retrying with exponential backoff on transient statuses
        and network errors. Returns ``(status, body_or_None, error_or_None, retries)`` —
        ``body`` is only populated on a 200 so callers treat non-200 as "try next
        endpoint"."""
        attempt = 0
        while True:
            try:
                status, body = await asyncio.to_thread(_fetch, url, self.timeout_seconds)
                if status == 200:
                    return status, body, None, attempt
                if status not in _RETRYABLE_STATUSES or attempt >= self.max_retries:
                    return status, None, f"HTTP {status}", attempt
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                if attempt >= self.max_retries:
                    return 0, None, str(exc), attempt
            attempt += 1
            # Classic exponential backoff, bounded.
            await asyncio.sleep(min(2**attempt, _MAX_BACKOFF_SECONDS))

    def parse(self, raw: RawOutput) -> Iterator[Subdomain]:
        if not raw.succeeded:
            return
        try:
            entries = json.loads(raw.log_path.read_text())
        except (json.JSONDecodeError, OSError):
            return

        seen: set[str] = set()
        for entry in entries:
            for name in entry.get("name_value", "").split("\n"):
                name = name.strip().lower().removeprefix("*.")
                if name and name not in seen and is_valid_hostname(name):
                    seen.add(name)
                    yield Subdomain(name=name, source_plugins={self.name})

    def report(self, parsed: Iterable[Subdomain], ctx: ScanContext) -> int:
        in_scope = filter_in_scope_subdomains(parsed, ctx.target.scope)
        return ctx.repos.subdomains.upsert_many(in_scope)
