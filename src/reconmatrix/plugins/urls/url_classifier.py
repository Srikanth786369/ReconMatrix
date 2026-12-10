"""URL classification stage — not an external tool. Runs the rule-based classifier
(``application/services/classifier.py``) once over every collected URL and persists the
resulting category tags. Kept as a plugin (rather than baked into the URL-collection
plugins) so it runs once, uniformly, over URLs from every source instead of being
duplicated per collector.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator

from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.application.services.classifier import classify_url
from reconmatrix.core.enums import PipelineStage


class UrlClassifierPlugin(Plugin[None]):
    name = "url-classifier"
    stage = PipelineStage.URL_CLASSIFICATION
    requires_binary = None
    timeout_seconds = 60
    max_retries = 0

    def prepare(self, ctx: ScanContext) -> Command | None:
        if not ctx.repos.urls.list_all():
            return None
        return Command(plugin_name=self.name, argv=[])

    async def run(self, command: Command, ctx: ScanContext) -> RawOutput:
        log_path = ctx.workspace.raw_log_path(self.name)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.write_text("")
        return RawOutput(
            plugin_name=self.name,
            log_path=log_path,
            exit_code=0,
            duration_seconds=0.0,
            line_count=0,
        )

    def parse(self, raw: RawOutput) -> Iterator[None]:
        return iter(())

    def report(self, parsed: Iterable[None], ctx: ScanContext) -> int:
        count = 0
        for url in ctx.repos.urls.list_all():
            categories = classify_url(url)
            if not categories:
                continue
            url_id = ctx.repos.urls.get_id_by_normalized_url(url.normalized_url)
            if url_id is None:
                continue
            ctx.repos.urls.add_categories(url_id, categories)
            count += 1
        return count
