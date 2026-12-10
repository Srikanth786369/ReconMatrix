"""katana (ProjectDiscovery) — active crawl/spider seeded from every live host.

Crawl aggressiveness follows the scan mode (see :class:`~reconmatrix.core.enums.ScanMode`):

* ``FAST`` — depth 1, quickest pass.
* ``NORMAL`` — depth 2 (the historical default).
* ``DEEP`` — depth 3 plus JS crawling (``-js-crawl``) and known-file crawling
  (``-known-files all``: robots.txt / sitemap.xml) for maximum URL discovery. The scan
  mode's timeout multiplier also gives DEEP a much longer crawl budget.

Uses ``-f url`` (plain one-URL-per-line output) rather than ``-jsonl``: the JSONL mode
embeds full request/response bodies per crawled page, unnecessary bulk for a
URL-collection stage.

Like amass, katana streams URLs as it crawls, so a hard timeout on a large site still
leaves every URL found so far in the log — :meth:`parse` reads that partial output and
:meth:`validate` keeps it rather than discarding a whole crawl that ran out of time.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator

from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.application.services.ingest_filter import urls_from_lines
from reconmatrix.core.domain.url import URL
from reconmatrix.core.enums import PipelineStage, ScanMode

_CRAWL_DEPTH: dict[ScanMode, int] = {
    ScanMode.FAST: 1,
    ScanMode.NORMAL: 2,
    ScanMode.DEEP: 3,
    ScanMode.AGGRESSIVE: 5,
}


class KatanaPlugin(Plugin[URL]):
    name = "katana"
    stage = PipelineStage.URL_COLLECTION
    requires_binary = "katana"
    timeout_seconds = 240
    max_retries = 1
    weight = 2  # active crawler — CPU/network heavy

    def prepare(self, ctx: ScanContext) -> Command | None:
        hosts = [h for h in ctx.repos.hosts.list_all() if h.is_live]
        if not hosts:
            return None
        mode = ctx.config.scan_mode if ctx.config else ScanMode.NORMAL
        concurrency = str(ctx.config.concurrency.katana_concurrency) if ctx.config else "3"
        depth = _CRAWL_DEPTH[mode]

        argv = [
            "katana",
            "-silent",
            "-f",
            "url",
            "-list",
            "-",
            "-depth",
            str(depth),
            "-concurrency",
            concurrency,
        ]
        if mode in (ScanMode.DEEP, ScanMode.AGGRESSIVE):
            argv += ["-js-crawl", "-known-files", "all"]
        if mode is ScanMode.AGGRESSIVE:
            # Extra discovery: crawl form actions and probe automatic form fillings.
            # ``-aff`` and ``-xhr`` emit the extra endpoint sources katana can see.
            argv += ["-aff", "-xhr", "-jsl"]

        stdin_data = "\n".join(h.url for h in hosts) + "\n"
        return Command(plugin_name=self.name, argv=argv, stdin_data=stdin_data)

    def validate(self, raw: RawOutput) -> bool:
        if raw.succeeded:
            return True
        # A timeout that still crawled and streamed URLs is a usable partial result.
        return raw.timed_out and raw.line_count > 0

    def parse(self, raw: RawOutput) -> Iterator[URL]:
        # Deliberately does NOT gate on raw.succeeded: partial crawl output on a timeout
        # holds real URLs, and the ingest filter drops non-http junk and crawler-captured
        # JS fragments (a crawler peeking into inline scripts can emit those).
        if not raw.log_path.exists():
            return
        with raw.log_path.open() as handle:
            yield from urls_from_lines(handle, self.name)

    def report(self, parsed: Iterable[URL], ctx: ScanContext) -> int:
        count = 0
        for url in parsed:
            ctx.repos.urls.upsert(url)
            count += 1
        return count
