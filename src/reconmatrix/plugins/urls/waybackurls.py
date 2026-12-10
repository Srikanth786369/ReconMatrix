"""waybackurls — historical URL collection from the Wayback Machine CDX API."""

from __future__ import annotations

from collections.abc import Iterable, Iterator

from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.application.services.ingest_filter import urls_from_lines
from reconmatrix.core.domain.url import URL
from reconmatrix.core.enums import PipelineStage


class WaybackurlsPlugin(Plugin[URL]):
    name = "waybackurls"
    stage = PipelineStage.URL_COLLECTION
    requires_binary = "waybackurls"
    timeout_seconds = 240
    max_retries = 0

    def prepare(self, ctx: ScanContext) -> Command | None:
        if not ctx.target.scope.root_domains:
            return None
        stdin_data = "\n".join(ctx.target.scope.root_domains) + "\n"
        return Command(
            plugin_name=self.name,
            argv=["waybackurls"],
            stdin_data=stdin_data,
        )

    def validate(self, raw: RawOutput) -> bool:
        if raw.succeeded:
            return True
        # Streams URLs to stdout; a timeout that already emitted some is a usable partial.
        return raw.timed_out and raw.line_count > 0

    def parse(self, raw: RawOutput) -> Iterator[URL]:
        if not raw.log_path.exists():
            return
        with raw.log_path.open() as handle:
            yield from urls_from_lines(handle, self.name)

    def timeout_hint(self) -> str | None:
        return (
            "waybackurls pulls from the Wayback Machine and can stall on a large archive; "
            "it kept what it streamed. Reproduce with: echo <domain> | waybackurls."
        )

    def report(self, parsed: Iterable[URL], ctx: ScanContext) -> int:
        count = 0
        for url in parsed:
            ctx.repos.urls.upsert(url)
            count += 1
        return count
