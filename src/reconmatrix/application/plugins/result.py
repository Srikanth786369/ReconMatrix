"""Plain data containers passed between a plugin's prepare/run/parse/report steps."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path


@dataclass(slots=True)
class Command:
    """A subprocess invocation a plugin wants the orchestrator to execute."""

    plugin_name: str
    argv: list[str]
    cwd: Path | None = None
    env: dict[str, str] | None = None
    stdin_data: str | None = None


@dataclass(slots=True)
class RawOutput:
    """The raw result of executing a Command — output is on disk, never held in RAM."""

    plugin_name: str
    log_path: Path
    exit_code: int
    duration_seconds: float
    line_count: int
    retries: int = 0
    timed_out: bool = False
    # Human-readable caveat on an otherwise-successful run (e.g. "budget reached: 7 of 25
    # hosts not scanned"). Recorded on the plugin run so partial coverage is never silent.
    note: str | None = None

    @property
    def succeeded(self) -> bool:
        return self.exit_code == 0 and not self.timed_out

    @classmethod
    def combine(
        cls,
        plugin_name: str,
        log_path: Path,
        results: Sequence[RawOutput],
        *,
        line_count: int,
        duration_seconds: float,
    ) -> RawOutput:
        """Aggregate the per-target outcomes of a fan-out plugin into one honest result.

        Plugins that invoke a tool once per host/IP (nmap, wafw00f, gowitness,
        feroxbuster, ip-enrichment, dig, ...) must not report a hardcoded
        ``exit_code=0`` — if *every* sub-run failed, the plugin failed, and the
        orchestrator/checkpoint layer must see that so ``--resume`` retries it instead
        of skipping it as done (the "marked successful despite failure" bug).

        Semantics: succeeds if at least one sub-run succeeded (partial success is still
        useful recon data worth keeping); fails with a representative non-zero exit code
        only if every sub-run failed. An empty fan-out (no targets) is a success —
        "nothing to do" is not a failure. ``timed_out`` is set only when every failed
        sub-run timed out, so the failure reason is reported accurately.
        """
        outcomes = list(results)
        if not outcomes or any(result.succeeded for result in outcomes):
            exit_code = 0
            timed_out = False
        else:
            exit_code = next(
                (result.exit_code for result in outcomes if result.exit_code != 0),
                outcomes[-1].exit_code,
            )
            timed_out = all(result.timed_out for result in outcomes)
        return cls(
            plugin_name=plugin_name,
            log_path=log_path,
            exit_code=exit_code,
            duration_seconds=duration_seconds,
            line_count=line_count,
            retries=sum(result.retries for result in outcomes),
            timed_out=timed_out,
        )


@dataclass(slots=True)
class PluginRunSummary:
    """Audit record of one plugin execution, persisted to the ``plugin_run`` table."""

    plugin_name: str
    stage: str
    status: str
    items_collected: int = 0
    error_message: str | None = None
    retries: int = 0
    duration_seconds: float = 0.0
    exit_code: int | None = None
