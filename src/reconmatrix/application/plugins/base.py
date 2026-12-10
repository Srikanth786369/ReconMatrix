"""The Plugin contract every recon tool implements:
``prepare -> run -> parse -> validate -> report``, with ``cleanup`` always run afterwards.

Plugins never call other plugins. If a plugin needs data another stage produced (e.g.
naabu needs live hosts), it reads that data from ``ctx.repos`` in ``prepare()`` — the
orchestrator alone decides what runs, in what order, and with what concurrency.

``prepare``, ``parse`` and ``report`` are abstract (every plugin must define them).
``run`` has a working subprocess default; ``validate`` and ``cleanup`` have safe
defaults (trust ``RawOutput.succeeded`` / do nothing), so the full six-method lifecycle
is available to every plugin without forcing boilerplate on the simple ones — a plugin
overrides ``validate``/``cleanup`` only when it has extra correctness checks or resources
to release.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from reconmatrix.application.plugins.process_runner import ProcessRunner
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.application.services.rate_governor import RateGovernor
from reconmatrix.core.domain.target import Target
from reconmatrix.core.enums import PipelineStage
from reconmatrix.core.events import EventBus

if TYPE_CHECKING:
    from reconmatrix.infrastructure.config.settings import Settings
    from reconmatrix.infrastructure.persistence.repositories.bundle import RepositoryBundle
    from reconmatrix.infrastructure.workspace.workspace import Workspace


@dataclass(slots=True)
class ScanContext:
    """Everything a plugin needs, injected by the orchestrator for one scan run."""

    scan_id: str
    target: Target
    workspace: Workspace
    config: Settings
    repos: RepositoryBundle
    process_runner: ProcessRunner
    event_bus: EventBus
    # Scan-scoped per-host adaptive rate advisor. HTTP-making plugins can consult
    # ``rate_governor.decide(host)`` for a recommended RPS cap and sleep hint before
    # firing a burst, and call ``rate_governor.record(host, status)`` on every response
    # so a 429 seen by one plugin cools the host down for the rest of the scan. Advisory
    # only — plugins choose how to apply the hint (feroxbuster via ``--rate-limit``,
    # async clients via ``asyncio.sleep``). Defaults so legacy ScanContext constructions
    # in older tests keep working without an explicit governor.
    rate_governor: RateGovernor = field(default_factory=RateGovernor)


class Plugin[T](ABC):
    """Base class for every recon-tool plugin.

    Concrete plugins set the class attributes and implement ``prepare``/``parse``/
    ``report``. ``run`` has a default subprocess-based implementation and only needs
    overriding for non-subprocess plugins (e.g. an HTTP-API-based source like crt.sh).
    """

    name: str
    stage: PipelineStage
    # Plugin version — surfaced by ``reconmatrix plugins list`` and the basis for the
    # plugin version-management / marketplace story. Bump when a plugin's behaviour changes.
    version: str = "1.0.0"
    requires_binary: str | None = None
    # Binaries used when present but not required (the plugin degrades gracefully without
    # them). Diagnostics only — never gates execution. e.g. whois → RDAP fallback.
    optional_binaries: tuple[str, ...] = ()
    timeout_seconds: int = 120
    max_retries: int = 1
    # How many scheduler concurrency slots this plugin consumes. Heavy tools that already
    # fan out internally (feroxbuster, nmap, katana, the URL probe) set this above 1 so
    # they don't oversubscribe CPU/RAM/network against lighter plugins. See Scheduler.
    weight: int = 1

    @abstractmethod
    def prepare(self, ctx: ScanContext) -> Command | None:
        """Build the command to execute, or None if there's nothing to do (e.g. no
        input data is available yet for this plugin)."""

    async def run(self, command: Command, ctx: ScanContext) -> RawOutput:
        log_path = ctx.workspace.raw_log_path(self.name)
        return await ctx.process_runner.run(
            command, log_path, self.timeout_seconds, self.max_retries
        )

    def validate(self, raw: RawOutput) -> bool:
        """Decide whether ``raw`` represents a trustworthy successful run.

        Returning ``False`` makes the orchestrator record the plugin as FAILED (never
        checkpointed as SUCCESS), so ``--resume`` will retry it. The default trusts the
        process outcome (``raw.succeeded``); a plugin overrides this when a zero exit
        code alone doesn't prove the output is usable (e.g. an API that returns 200 with
        an error body). Kept synchronous and side-effect-free — it only inspects
        ``raw``, it must not touch ``ctx.repos``."""
        return raw.succeeded

    @abstractmethod
    def parse(self, raw: RawOutput) -> Iterator[T]:
        """Streaming parse of the raw output log into domain model instances. Must
        not load the entire output into memory for high-volume tools."""

    @abstractmethod
    def report(self, parsed: Iterable[T], ctx: ScanContext) -> int:
        """Persist parsed records via ``ctx.repos`` (upsert/dedup lives in the
        repository). Returns the number of items collected, for progress reporting."""

    def skip_reason(self, ctx: ScanContext) -> str:
        """Why this plugin produced no command to run (``prepare`` returned ``None``) — an
        *expected* skip from missing upstream input, not a failure. Recorded on the plugin
        run so the summary explains every skip. Plugins override this with a specific reason
        (e.g. "no live hosts"); the default is generic."""
        return "no eligible input (an upstream stage produced nothing this plugin needs)"

    def timeout_hint(self) -> str | None:
        """A short, actionable diagnostic surfaced when this plugin times out (e.g. the
        manual command to reproduce it, or which config knob raises the limit). ``None``
        (the default) means no hint. Shown in the plugin-run error field and the summary."""
        return None

    def cleanup(self, ctx: ScanContext) -> None:  # noqa: B027 - intentional no-op default, not abstract
        """Release any resources the plugin acquired (temp files, handles). Always run
        by the orchestrator after the plugin finishes — success, failure, or
        cancellation — so nothing leaks on a partial/interrupted scan. The default does
        nothing; a plugin's ``cleanup`` must be idempotent and must never raise (the
        orchestrator suppresses exceptions here so a cleanup error can't sink the scan,
        but a well-behaved plugin should not rely on that)."""
