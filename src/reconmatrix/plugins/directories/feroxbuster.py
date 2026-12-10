"""feroxbuster — directory/file brute force against every live host.

Reliability & politeness (the mission's "HTTP 429" problem):

* ``--auto-tune`` — feroxbuster automatically lowers its request rate and thread count
  when it sees an excessive error/429 rate, then recovers. This is the primary adaptive
  rate-limiting / automatic-thread-reduction mechanism, on by default.
* an optional ``--rate-limit`` requests/second cap (config ``feroxbuster.rate_limit``).
* a **random per-host User-Agent** (``-a``) and a small **random pre-scan jitter** so a
  large scope doesn't start every host's brute force in the same instant.

Everything is configurable via ``[feroxbuster]`` settings (threads, host cap, wordlist,
auto-tune, rate limit) and the scan mode (recursion depth: 1 for FAST/NORMAL, 2 for DEEP).
Runs once per host, fan-out concurrency capped via ``ConcurrencyConfig`` so a large scope
still finishes within the recon budget.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import random
from collections.abc import Iterable, Iterator
from pathlib import Path

from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.fanout import bounded_fanout
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.application.services.normalizer import normalize_url
from reconmatrix.core.enums import PipelineStage, ScanMode
from reconmatrix.infrastructure.persistence.repositories.directory_repo import DirectoryEntry

_WORDLIST_PATH = Path(__file__).parent / "wordlist.txt"
_DEFAULT_MAX_HOSTS = 25
_DEFAULT_THREADS = 20
_MAX_JITTER_SECONDS = 1.5

# Recursion depth per scan mode. DEEP recurses one level to find nested directories.
_RECURSION_DEPTH: dict[ScanMode, int] = {
    ScanMode.FAST: 1,
    ScanMode.NORMAL: 1,
    ScanMode.DEEP: 2,
    ScanMode.AGGRESSIVE: 3,
}

# A small pool of realistic desktop/mobile browser User-Agents; one is chosen at random
# per host so requests don't all carry an obvious scanner fingerprint.
_USER_AGENTS: tuple[str, ...] = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) "
    "Version/17.1 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.1 Mobile/15E148 Safari/604.1",
)


def _build_ferox_argv(
    host_url: str,
    wordlist: str,
    threads: int,
    depth: int,
    auto_tune: bool,
    rate_limit: int | None,
    user_agent: str,
) -> list[str]:
    argv = [
        "feroxbuster",
        "-u",
        host_url,
        "-w",
        wordlist,
        "--silent",
        "--json",
        "-d",
        str(depth),
        "-t",
        str(threads),
        "-a",
        user_agent,
    ]
    if auto_tune:
        argv.append("--auto-tune")
    if rate_limit:
        argv += ["--rate-limit", str(rate_limit)]
    return argv


class FeroxbusterPlugin(Plugin[DirectoryEntry]):
    name = "feroxbuster"
    stage = PipelineStage.DIRECTORY_DISCOVERY
    requires_binary = "feroxbuster"
    timeout_seconds = 180
    max_retries = 1
    weight = 2  # fans out per-host internally — throttle against lighter plugins

    def skip_reason(self, ctx: ScanContext) -> str:
        return 'no live hosts for directory discovery (httpx detected none)'

    def prepare(self, ctx: ScanContext) -> Command | None:
        hosts = [h for h in ctx.repos.hosts.list_all() if h.is_live]
        if not hosts:
            return None
        return Command(plugin_name=self.name, argv=["feroxbuster"])  # real work happens in run()

    async def run(self, command: Command, ctx: ScanContext) -> RawOutput:
        ferox = ctx.config.feroxbuster if ctx.config else None
        threads = ferox.threads if ferox else _DEFAULT_THREADS
        max_hosts = ferox.max_hosts if ferox else _DEFAULT_MAX_HOSTS
        wordlist = ferox.wordlist if ferox and ferox.wordlist else str(_WORDLIST_PATH)
        auto_tune = ferox.auto_tune if ferox else True
        rate_limit = ferox.rate_limit if ferox else None
        mode = ctx.config.scan_mode if ctx.config else ScanMode.NORMAL
        depth = _RECURSION_DEPTH[mode]
        concurrency = ctx.config.concurrency.feroxbuster_concurrency if ctx.config else 2

        hosts = [h for h in ctx.repos.hosts.list_all() if h.is_live][:max_hosts]
        combined_log = ctx.workspace.raw_log_path(self.name)
        combined_log.parent.mkdir(parents=True, exist_ok=True)

        async def _bust(host_url: str) -> tuple[RawOutput, str | None]:
            # Random jitter staggers host starts (bounded_fanout holds the slot meanwhile,
            # which is fine: it is a few seconds against a multi-minute bust).
            await asyncio.sleep(random.uniform(0, _MAX_JITTER_SECONDS))
            # Consult the scan-wide rate governor. If another plugin saw 429/WAF on this
            # host we honour its sleep hint and cap --rate-limit at the governor's RPS.
            # The configured ``rate_limit`` still acts as an absolute ceiling.
            governor = getattr(ctx, "rate_governor", None)
            effective_rate = rate_limit
            if governor is not None:
                host_only = host_url.split("://", 1)[-1].split("/", 1)[0]
                decision = governor.decide(host_only)
                if decision.sleep_before > 0:
                    await asyncio.sleep(decision.sleep_before)
                if decision.throttled:
                    governed = max(1, int(decision.requests_per_second))
                    effective_rate = min(governed, rate_limit) if rate_limit else governed
            sub_log = ctx.workspace.raw_log_path(
                f"{self.name}-{host_url.replace('://', '_').replace('/', '_')}"
            )
            sub_command = Command(
                plugin_name=self.name,
                argv=_build_ferox_argv(
                    host_url,
                    wordlist,
                    threads,
                    depth,
                    auto_tune,
                    effective_rate,
                    random.choice(_USER_AGENTS),
                ),
            )
            result = await ctx.process_runner.run(
                sub_command, sub_log, self.timeout_seconds, self.max_retries
            )
            # feroxbuster streams one JSON line per hit, so a run that hit its timeout still
            # holds every path found so far — keep it (a truncated last line is skipped by
            # parse()). Only a genuine tool failure contributes nothing.
            keep = result.succeeded or result.timed_out
            text = sub_log.read_text(errors="replace") if keep and sub_log.exists() else None
            return result, text

        budget = ctx.config.fanout_budget_seconds if ctx.config else 0.0
        fanout = await bounded_fanout(
            [h.url for h in hosts], _bust, concurrency=concurrency, budget_seconds=budget
        )
        outcomes = fanout.results

        line_count = 0
        with combined_log.open("w") as out:
            for _, text in outcomes:
                if not text:
                    continue
                out.write(text)
                if not text.endswith("\n"):
                    out.write("\n")
                line_count += text.count("\n")

        # FAILED only if every per-host bust failed, so a total feroxbuster failure isn't
        # checkpointed as SUCCESS (see RawOutput.combine).
        combined = RawOutput.combine(
            self.name,
            combined_log,
            [result for result, _ in outcomes],
            line_count=line_count,
            duration_seconds=sum(result.duration_seconds for result, _ in outcomes),
        )
        timed_out_hosts = sum(1 for result, _ in outcomes if result.timed_out)
        notes = [n for n in (fanout.note("hosts"),) if n]
        if timed_out_hosts:
            notes.append(
                f"{timed_out_hosts} host(s) hit the per-host timeout; partial results kept"
            )
        combined.note = "; ".join(notes) or None
        return combined

    def validate(self, raw: RawOutput) -> bool:
        if raw.succeeded:
            return True
        # Every host timed out but they streamed hits first: a usable partial result (same
        # rule as katana) rather than discarding every discovered path.
        return raw.timed_out and raw.line_count > 0

    def parse(self, raw: RawOutput) -> Iterator[DirectoryEntry]:
        if not raw.log_path.exists():
            return
        with raw.log_path.open() as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if data.get("type") != "response":
                    continue
                url = data.get("url")
                if not url:
                    continue
                # Canonicalize the directory URL (collapse //, drop trailing slash / default
                # port) so it dedups consistently with collected URLs; fall back to the raw
                # value if it isn't http(s).
                with contextlib.suppress(ValueError):
                    url = normalize_url(url)
                yield DirectoryEntry(
                    url=url,
                    status_code=data.get("status"),
                    content_length=data.get("content_length"),
                    source_plugin=self.name,
                )

    def report(self, parsed: Iterable[DirectoryEntry], ctx: ScanContext) -> int:
        count = 0
        for entry in parsed:
            ctx.repos.directories.upsert(entry)
            count += 1
        return count
