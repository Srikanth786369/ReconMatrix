"""gowitness — visual screenshot capture of every live host.

Run once per host into a dedicated per-host subdirectory (rather than relying on a
predictable output filename, which varies across gowitness versions) so we can pick up
whatever image file it produced without depending on its internal naming scheme. Only
the file path is ever stored — bytes never enter the database or the HTML report.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator

from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.fanout import bounded_fanout
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.core.domain.screenshot import Screenshot
from reconmatrix.core.enums import PipelineStage

_MAX_HOSTS_PER_SCAN = 60
_MAX_CONCURRENT_CAPTURES = 4
_UNSAFE_CHARS_RE = re.compile(r"[^a-zA-Z0-9_.-]")


def _sanitize(url: str) -> str:
    return _UNSAFE_CHARS_RE.sub("_", url)[:120]


class GowitnessPlugin(Plugin[Screenshot]):
    name = "gowitness"
    stage = PipelineStage.SCREENSHOT_CAPTURE
    requires_binary = "gowitness"
    timeout_seconds = 45
    max_retries = 0

    def skip_reason(self, ctx: ScanContext) -> str:
        return 'no live hosts to screenshot (httpx detected none)'

    def prepare(self, ctx: ScanContext) -> Command | None:
        hosts = [h for h in ctx.repos.hosts.list_all() if h.is_live]
        if not hosts:
            return None
        return Command(plugin_name=self.name, argv=["gowitness"])  # real work happens in run()

    async def run(self, command: Command, ctx: ScanContext) -> RawOutput:
        hosts = [h for h in ctx.repos.hosts.list_all() if h.is_live][:_MAX_HOSTS_PER_SCAN]
        combined_log = ctx.workspace.raw_log_path(self.name)
        combined_log.parent.mkdir(parents=True, exist_ok=True)

        async def _capture(host_url: str) -> tuple[RawOutput, tuple[str, str] | None]:
            host_dir = ctx.workspace.screenshots_dir / _sanitize(host_url)
            host_dir.mkdir(parents=True, exist_ok=True)
            sub_log = ctx.workspace.raw_log_path(f"{self.name}-{_sanitize(host_url)}")
            sub_command = Command(
                plugin_name=self.name,
                argv=["gowitness", "scan", "single", "-u", host_url, "-s", str(host_dir)],
            )
            result = await ctx.process_runner.run(
                sub_command, sub_log, self.timeout_seconds, self.max_retries
            )
            if not result.succeeded:
                return result, None
            images = sorted(host_dir.glob("*.png")) + sorted(host_dir.glob("*.jpeg"))
            if not images:
                return result, None
            return result, (host_url, str(images[0].relative_to(ctx.workspace.stage_root)))

        fanout = await bounded_fanout(
            [h.url for h in hosts],
            _capture,
            concurrency=_MAX_CONCURRENT_CAPTURES,
            budget_seconds=ctx.config.fanout_budget_seconds if ctx.config else 0.0,
        )
        outcomes = fanout.results

        line_count = 0
        with combined_log.open("w") as out:
            for _, item in outcomes:
                if item is None:
                    continue
                host_url, path = item
                out.write(f"{host_url}\t{path}\n")
                line_count += 1

        # FAILED only if every capture failed, so a total gowitness failure isn't
        # checkpointed as SUCCESS (see RawOutput.combine).
        combined = RawOutput.combine(
            self.name,
            combined_log,
            [result for result, _ in outcomes],
            line_count=line_count,
            duration_seconds=sum(result.duration_seconds for result, _ in outcomes),
        )
        combined.note = fanout.note("hosts")
        return combined

    def parse(self, raw: RawOutput) -> Iterator[Screenshot]:
        if not raw.log_path.exists():
            return
        with raw.log_path.open() as handle:
            for line in handle:
                line = line.strip()
                if not line or "\t" not in line:
                    continue
                host_url, path = line.split("\t", 1)
                yield Screenshot(host_url=host_url, file_path=path, status="captured")

    def report(self, parsed: Iterable[Screenshot], ctx: ScanContext) -> int:
        count = 0
        for shot in parsed:
            host_id = ctx.repos.hosts.get_id_by_url(shot.host_url)
            if host_id is None:
                continue
            ctx.repos.screenshots.upsert(shot, host_id)
            count += 1
        return count
