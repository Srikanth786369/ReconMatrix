"""waymore — deep historical URL collection (Wayback Machine, CommonCrawl, OTX,
URLScan, GhostArchive). API-key-gated providers (VirusTotal, IntelX) are excluded so
the plugin works with zero configuration, matching every other provider in this
framework.

waymore writes its URL list to an explicit output file (``-oU``) rather than stdout,
so ``parse()`` reads that file instead of the default subprocess log.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from pathlib import Path

from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.application.services.ingest_filter import urls_from_lines
from reconmatrix.core.domain.url import URL
from reconmatrix.core.enums import PipelineStage


class WaymorePlugin(Plugin[URL]):
    name = "waymore"
    stage = PipelineStage.URL_COLLECTION
    requires_binary = "waymore"
    timeout_seconds = 240
    max_retries = 0

    def _output_path(self, ctx: ScanContext) -> Path:
        return ctx.workspace.raw_dir / f"{self.name}-urls.txt"

    def prepare(self, ctx: ScanContext) -> Command | None:
        if not ctx.target.scope.root_domains:
            return None
        domain = ctx.target.scope.root_domains[0]
        return Command(
            plugin_name=self.name,
            argv=[
                "waymore",
                "-i",
                domain,
                "-mode",
                "U",
                "-oU",
                str(self._output_path(ctx)),
                "-t",
                "15",
                "-xvt",
                "-xix",
            ],
        )

    def validate(self, raw: RawOutput) -> bool:
        if raw.succeeded:
            return True
        # waymore writes URLs to its -oU output file incrementally, so a timeout that already
        # wrote some is a usable partial result (its progress goes to stdout, not the URLs,
        # so line_count can't be used — check the output file instead).
        if not raw.timed_out:
            return False
        output_path = raw.log_path.parent / f"{self.name}-urls.txt"
        return output_path.exists() and output_path.stat().st_size > 0

    def parse(self, raw: RawOutput) -> Iterator[URL]:
        output_path = raw.log_path.parent / f"{self.name}-urls.txt"
        if not output_path.exists():
            return
        with output_path.open() as handle:
            yield from urls_from_lines(handle, self.name)

    def timeout_hint(self) -> str | None:
        return (
            "waymore is thorough but slow (multiple sources + rate limits); it kept what it "
            "wrote to its output file. Reproduce with: waymore -i <domain> -mode U, or raise "
            "this plugin's timeout / reduce sources."
        )

    def report(self, parsed: Iterable[URL], ctx: ScanContext) -> int:
        count = 0
        for url in parsed:
            ctx.repos.urls.upsert(url)
            count += 1
        return count
