"""Employee / organization OSINT collection (stage OSINT_COLLECTION).

Fetches a small set of public pages per live host — the homepage plus common
contact/about/team pages and ``security.txt``/``humans.txt`` — and extracts the
published contact information (emails, LinkedIn/GitHub/GitLab/Twitter profiles, phone
numbers, company names) via the ``osint_extract`` service. Recon only: only publicly
served pages are read, and only publicly published contact info is recorded.

No external binary: pages are fetched in-process with the stdlib (bounded concurrency,
capped body reads), the same pattern as the other in-process plugins.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Iterable, Iterator

from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.application.services import http_client
from reconmatrix.application.services.osint_extract import extract_osint
from reconmatrix.core.domain.osint import OsintEntry
from reconmatrix.core.enums import PipelineStage

_DEFAULT_MAX_HOSTS = 10
_MAX_CONCURRENT_FETCHES = 10
_MAX_BODY_BYTES = 1_000_000
_FETCH_TIMEOUT_SECONDS = 8
_OSINT_PATHS = (
    "",
    "/contact",
    "/contact-us",
    "/about",
    "/about-us",
    "/team",
    "/careers",
    "/humans.txt",
    "/.well-known/security.txt",
)


def _fetch(url: str) -> str | None:
    return http_client.fetch_text(
        url, timeout=float(_FETCH_TIMEOUT_SECONDS), max_bytes=_MAX_BODY_BYTES
    )


class EmployeeOsintPlugin(Plugin[OsintEntry]):
    name = "employee-osint"
    stage = PipelineStage.OSINT_COLLECTION
    requires_binary = None
    timeout_seconds = 90
    max_retries = 0
    weight = 2

    def _enabled(self, ctx: ScanContext) -> bool:
        cfg = getattr(ctx.config, "osint", None)
        return bool(cfg.enabled) if cfg is not None else True

    def _hosts(self, ctx: ScanContext) -> list[str]:
        cfg = getattr(ctx.config, "osint", None)
        limit = cfg.max_hosts if cfg is not None else _DEFAULT_MAX_HOSTS
        return [h.url for h in ctx.repos.hosts.list_all() if h.is_live][:limit]

    def skip_reason(self, ctx: ScanContext) -> str:
        return 'no live hosts for OSINT (httpx detected none, or disabled)'

    def prepare(self, ctx: ScanContext) -> Command | None:
        if not self._enabled(ctx) or not self._hosts(ctx):
            return None
        return Command(plugin_name=self.name, argv=[])

    async def run(self, command: Command, ctx: ScanContext) -> RawOutput:
        log_path = ctx.workspace.raw_log_path(self.name)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        targets = [
            (host, host.rstrip("/") + path)
            for host in self._hosts(ctx)
            for path in _OSINT_PATHS
        ]
        semaphore = asyncio.Semaphore(_MAX_CONCURRENT_FETCHES)

        async def _get(host: str, url: str) -> tuple[str, str] | None:
            async with semaphore:
                body = await asyncio.to_thread(_fetch, url)
            return (host, body) if body else None

        results = await asyncio.gather(*(_get(host, url) for host, url in targets))

        # Scope extracted emails to the target's own domains so third-party contacts quoted
        # on the page (support widgets, partner emails) and vendor/telemetry addresses don't
        # get recorded as the organization's people.
        email_domains = frozenset(
            d.lower().strip().rstrip(".")
            for d in ctx.target.scope.root_domains
            if d and d.strip()
        ) or None

        # dedup entries across all fetched pages, remembering the first host they came from
        entries: dict[tuple[str, str], dict[str, object]] = {}
        for item in results:
            if item is None:
                continue
            host, body = item
            for match in extract_osint(body, email_domains=email_domains):
                key = (match.kind, match.value.lower())
                entries.setdefault(
                    key,
                    {
                        "kind": match.kind,
                        "value": match.value,
                        "handle": match.handle,
                        "source": host,
                    },
                )

        with log_path.open("w") as out:
            for entry in entries.values():
                out.write(json.dumps(entry) + "\n")

        return RawOutput(
            plugin_name=self.name,
            log_path=log_path,
            exit_code=0,
            duration_seconds=0.0,
            line_count=len(entries),
        )

    def parse(self, raw: RawOutput) -> Iterator[OsintEntry]:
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
                if not data.get("kind") or not data.get("value"):
                    continue
                yield OsintEntry(
                    kind=data["kind"],
                    value=data["value"],
                    handle=data.get("handle"),
                    source=data.get("source", ""),
                    source_plugin=self.name,
                )

    def report(self, parsed: Iterable[OsintEntry], ctx: ScanContext) -> int:
        count = 0
        for entry in parsed:
            ctx.repos.osint.upsert(entry)
            count += 1
        return count
