"""wafw00f — WAF fingerprinting against every live host.

wafw00f doesn't take a batch stdin list of targets, so this plugin overrides ``run()``
to invoke it once per live host (bounded, concurrency-limited), the same pattern the
IP-whois enrichment plugin uses for per-target subprocess fan-out.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Iterable, Iterator

from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.core.domain.waf import WAFResult
from reconmatrix.core.enums import PipelineStage

_MAX_CONCURRENT_LOOKUPS = 6
_MAX_HOSTS_PER_SCAN = 50


class Wafw00fPlugin(Plugin[WAFResult]):
    name = "wafw00f"
    stage = PipelineStage.WAF_DETECTION
    requires_binary = "wafw00f"
    timeout_seconds = 45
    max_retries = 0

    def skip_reason(self, ctx: ScanContext) -> str:
        return 'no live hosts for WAF detection (httpx detected none)'

    def prepare(self, ctx: ScanContext) -> Command | None:
        hosts = [h for h in ctx.repos.hosts.list_all() if h.is_live]
        if not hosts:
            return None
        return Command(plugin_name=self.name, argv=["wafw00f"])  # real work happens in run()

    async def run(self, command: Command, ctx: ScanContext) -> RawOutput:
        urls = [h.url for h in ctx.repos.hosts.list_all() if h.is_live][:_MAX_HOSTS_PER_SCAN]
        combined_log = ctx.workspace.raw_log_path(self.name)
        combined_log.parent.mkdir(parents=True, exist_ok=True)

        semaphore = asyncio.Semaphore(_MAX_CONCURRENT_LOOKUPS)

        async def _probe(url: str) -> tuple[RawOutput, str | None]:
            async with semaphore:
                sub_log = ctx.workspace.raw_log_path(
                    f"{self.name}-{url.replace('://', '_').replace('/', '_')}"
                )
                sub_command = Command(
                    plugin_name=self.name, argv=["wafw00f", url, "-a", "-f", "json"]
                )
                result = await ctx.process_runner.run(
                    sub_command, sub_log, self.timeout_seconds, self.max_retries
                )
                text = sub_log.read_text(errors="replace") if result.succeeded else None
                return result, text

        outcomes = await asyncio.gather(*(_probe(url) for url in urls))

        line_count = 0
        with combined_log.open("w") as out:
            for _, text in outcomes:
                if not text:
                    continue
                out.write(text.strip() + "\n")
                line_count += 1

        # FAILED only if every per-host probe failed, so a total wafw00f failure isn't
        # checkpointed as SUCCESS (see RawOutput.combine).
        return RawOutput.combine(
            self.name,
            combined_log,
            [result for result, _ in outcomes],
            line_count=line_count,
            duration_seconds=sum(result.duration_seconds for result, _ in outcomes),
        )

    def parse(self, raw: RawOutput) -> Iterator[WAFResult]:
        if not raw.log_path.exists():
            return
        with raw.log_path.open() as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    entries = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(entries, dict):
                    entries = [entries]
                for entry in entries:
                    url = entry.get("url")
                    if not url:
                        continue
                    yield WAFResult(
                        host_url=url,
                        name=entry.get("firewall"),
                        detected=bool(entry.get("detected", False)),
                        source_plugin=self.name,
                    )

    def report(self, parsed: Iterable[WAFResult], ctx: ScanContext) -> int:
        count = 0
        for waf in parsed:
            host_id = ctx.repos.hosts.get_id_by_url(waf.host_url)
            if host_id is None:
                continue
            ctx.repos.waf.upsert(waf, host_id)
            count += 1
            # Teach the rate governor that this host is behind a WAF so later HTTP-making
            # plugins (feroxbuster, URL-probe, OSINT fetches) slow down against it rather
            # than tripping bans. "Generic" / undetected WAFs are ignored — only a named
            # firewall is a signal strong enough to pay the throttling cost.
            if waf.detected and waf.name and waf.name.lower() not in ("generic", "none"):
                governor = getattr(ctx, "rate_governor", None)
                if governor is not None:
                    host_only = waf.host_url.split("://", 1)[-1].split("/", 1)[0]
                    governor.mark_waf_block(host_only)
        return count
