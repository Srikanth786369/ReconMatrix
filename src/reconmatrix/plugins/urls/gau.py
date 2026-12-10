"""gau (getallurls) — historical URL collection from Wayback/CommonCrawl/OTX/URLScan."""

from __future__ import annotations

from collections.abc import Iterable, Iterator

from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.application.services.ingest_filter import urls_from_lines
from reconmatrix.core.domain.url import URL
from reconmatrix.core.enums import PipelineStage


class GauPlugin(Plugin[URL]):
    name = "gau"
    stage = PipelineStage.URL_COLLECTION
    requires_binary = "gau"
    timeout_seconds = 240
    max_retries = 0

    def prepare(self, ctx: ScanContext) -> Command | None:
        if not ctx.target.scope.root_domains:
            return None
        stdin_data = "\n".join(ctx.target.scope.root_domains) + "\n"
        return Command(
            plugin_name=self.name,
            argv=["gau", "--subs"],
            stdin_data=stdin_data,
        )

    def validate(self, raw: RawOutput) -> bool:
        if raw.succeeded:
            return True
        # gau streams URLs to stdout as it queries each archive, so a 240s timeout that
        # already emitted URLs is a usable partial result — keep it rather than discarding
        # everything collected so far (the reported "timed out with zero items" failure).
        return raw.timed_out and raw.line_count > 0

    def parse(self, raw: RawOutput) -> Iterator[URL]:
        # Not gated on raw.succeeded: a timeout's streamed output holds real URLs; the
        # ingest filter drops any truncated/garbage final line.
        if not raw.log_path.exists():
            return
        with raw.log_path.open() as handle:
            yield from urls_from_lines(handle, self.name)

    def timeout_hint(self) -> str | None:
        return (
            "gau queries several archives and can be slow on large histories; it kept what "
            "it streamed. Reproduce with: gau --subs <domain> --threads 5 "
            "--providers wayback,commoncrawl  (or raise this plugin's timeout)."
        )

    def report(self, parsed: Iterable[URL], ctx: ScanContext) -> int:
        count = 0
        for url in parsed:
            ctx.repos.urls.upsert(url)
            count += 1
        return count
