"""Orchestrator behavior with fake in-memory plugins — no real subprocesses, no
network. Covers the invariants the architecture promises: DAG dependency ordering,
checkpoint-based resume, missing-binary-is-not-fatal, and failure isolation between
sibling plugins.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

import pytest

from reconmatrix.application.pipeline.orchestrator import PipelineEngine
from reconmatrix.application.pipeline.scheduler import Scheduler
from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.process_runner import ProcessRunner
from reconmatrix.application.plugins.registry import PluginRegistry
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.core.domain.target import Target
from reconmatrix.core.enums import PipelineStage
from reconmatrix.core.events import EventBus
from reconmatrix.infrastructure.persistence.db import create_session_factory
from reconmatrix.infrastructure.persistence.repositories.bundle import RepositoryBundle
from reconmatrix.infrastructure.workspace.workspace import Workspace


class RecordingPlugin(Plugin[Any]):
    """A fake plugin that records when it ran instead of shelling out to a real tool."""

    def __init__(
        self,
        name: str,
        stage: PipelineStage,
        order_log: list[str],
        requires_binary: str | None = None,
        should_fail: bool = False,
        exit_code: int = 0,
        validate_result: bool | None = None,
        cleanup_log: list[str] | None = None,
        delay: float = 0.0,
        timings: dict[str, float] | None = None,
    ) -> None:
        self.name = name
        self.stage = stage
        self.requires_binary = requires_binary
        self.timeout_seconds = 5
        self.max_retries = 0
        self.weight = 1
        self._order_log = order_log
        self._should_fail = should_fail
        self._exit_code = exit_code
        self._validate_result = validate_result
        self._cleanup_log = cleanup_log
        self._delay = delay
        self._timings = timings
        self.run_count = 0

    def prepare(self, ctx: ScanContext) -> Command | None:
        return Command(plugin_name=self.name, argv=["true"])

    async def run(self, command: Command, ctx: ScanContext) -> RawOutput:
        self.run_count += 1
        self._order_log.append(self.name)
        if self._timings is not None:
            self._timings[f"{self.name}_start"] = asyncio.get_running_loop().time()
        if self._should_fail:
            raise RuntimeError("simulated plugin failure")
        if self._delay:
            await asyncio.sleep(self._delay)
        if self._timings is not None:
            self._timings[f"{self.name}_end"] = asyncio.get_running_loop().time()
        return RawOutput(
            plugin_name=self.name,
            log_path=ctx.workspace.raw_log_path(self.name),
            exit_code=self._exit_code,
            duration_seconds=0.01,
            line_count=0,
        )

    def validate(self, raw: RawOutput) -> bool:
        if self._validate_result is not None:
            return self._validate_result
        return super().validate(raw)

    def parse(self, raw: RawOutput) -> Iterator[Any]:
        return iter(())

    def report(self, parsed: Iterable[Any], ctx: ScanContext) -> int:
        return 0

    def cleanup(self, ctx: ScanContext) -> None:
        if self._cleanup_log is not None:
            self._cleanup_log.append(self.name)


@pytest.fixture
def make_ctx(tmp_path: Path):
    def _make(scan_id: str = "scan-1") -> ScanContext:
        target = Target.from_string("example.com")
        workspace = Workspace.create(tmp_path, "example.com", scan_id)
        session = create_session_factory(workspace.db_path)()
        repos = RepositoryBundle.create(session, scan_id)
        repos.scan.create(scan_id, target)
        repos.commit()
        return ScanContext(
            scan_id=scan_id,
            target=target,
            workspace=workspace,
            config=None,  # type: ignore[arg-type]
            repos=repos,
            process_runner=ProcessRunner(),
            event_bus=EventBus(),
        )

    return _make


@pytest.mark.asyncio
async def test_dag_respects_stage_dependencies(make_ctx) -> None:
    order: list[str] = []
    registry = PluginRegistry()
    registry.register(RecordingPlugin("subfinder", PipelineStage.SUBDOMAIN_ENUM, order))
    registry.register(RecordingPlugin("dnsx", PipelineStage.DNS_RESOLUTION, order))
    registry.register(RecordingPlugin("httpx", PipelineStage.LIVE_HOST_DETECTION, order))
    engine = PipelineEngine(registry, Scheduler(max_concurrent=4))
    ctx = make_ctx()

    await engine.run(ctx)

    assert order.index("subfinder") < order.index("dnsx") < order.index("httpx")
    assert ctx.repos.checkpoints.is_done(PipelineStage.LIVE_HOST_DETECTION, "httpx")


@pytest.mark.asyncio
async def test_resume_skips_already_completed_plugins(make_ctx) -> None:
    order: list[str] = []
    plugin = RecordingPlugin("subfinder", PipelineStage.SUBDOMAIN_ENUM, order)
    registry = PluginRegistry()
    registry.register(plugin)
    engine = PipelineEngine(registry, Scheduler(max_concurrent=4))
    ctx = make_ctx()

    await engine.run(ctx)
    assert plugin.run_count == 1

    await engine.run(ctx)  # resume, no --force
    assert plugin.run_count == 1  # checkpoint already SUCCESS, so it was skipped


@pytest.mark.asyncio
async def test_force_reruns_completed_plugins(make_ctx) -> None:
    order: list[str] = []
    plugin = RecordingPlugin("subfinder", PipelineStage.SUBDOMAIN_ENUM, order)
    registry = PluginRegistry()
    registry.register(plugin)
    engine = PipelineEngine(registry, Scheduler(max_concurrent=4))
    ctx = make_ctx()

    await engine.run(ctx)
    await engine.run(ctx, force=True)

    assert plugin.run_count == 2


@pytest.mark.asyncio
async def test_missing_binary_is_skipped_not_fatal(make_ctx) -> None:
    order: list[str] = []
    plugin = RecordingPlugin(
        "ghost-tool",
        PipelineStage.SUBDOMAIN_ENUM,
        order,
        requires_binary="definitely-not-a-real-binary-xyz",
    )
    registry = PluginRegistry()
    registry.register(plugin)
    engine = PipelineEngine(registry, Scheduler(max_concurrent=4))
    ctx = make_ctx()

    await engine.run(ctx)  # must not raise

    assert plugin.run_count == 0
    # Not marked done — if the binary appears later, resume should retry it.
    assert not ctx.repos.checkpoints.is_done(PipelineStage.SUBDOMAIN_ENUM, "ghost-tool")


@pytest.mark.asyncio
async def test_one_plugin_failure_does_not_block_sibling_plugins(make_ctx) -> None:
    order: list[str] = []
    registry = PluginRegistry()
    registry.register(
        RecordingPlugin("broken", PipelineStage.SUBDOMAIN_ENUM, order, should_fail=True)
    )
    registry.register(RecordingPlugin("healthy", PipelineStage.SUBDOMAIN_ENUM, order))
    engine = PipelineEngine(registry, Scheduler(max_concurrent=4))
    ctx = make_ctx()

    await engine.run(ctx)  # must not raise despite "broken" throwing

    assert "healthy" in order
    assert ctx.repos.checkpoints.is_done(PipelineStage.SUBDOMAIN_ENUM, "healthy")
    assert not ctx.repos.checkpoints.is_done(PipelineStage.SUBDOMAIN_ENUM, "broken")


@pytest.mark.asyncio
async def test_nonzero_exit_is_not_checkpointed_as_success(make_ctx) -> None:
    # A run() that returns a non-succeeded RawOutput (the fan-out "every sub-run failed"
    # case) must be recorded as FAILED, so --resume retries it rather than skipping it.
    order: list[str] = []
    plugin = RecordingPlugin("failing-tool", PipelineStage.SUBDOMAIN_ENUM, order, exit_code=1)
    registry = PluginRegistry()
    registry.register(plugin)
    engine = PipelineEngine(registry, Scheduler(max_concurrent=4))
    ctx = make_ctx()

    await engine.run(ctx)

    assert plugin.run_count == 1
    assert not ctx.repos.checkpoints.is_done(PipelineStage.SUBDOMAIN_ENUM, "failing-tool")

    # A subsequent resume must actually re-run it (it was never checkpointed done).
    await engine.run(ctx)
    assert plugin.run_count == 2


@pytest.mark.asyncio
async def test_validate_rejecting_output_marks_failed(make_ctx) -> None:
    # A clean exit (exit_code 0) that validate() rejects must NOT be checkpointed done.
    order: list[str] = []
    plugin = RecordingPlugin(
        "distrustful", PipelineStage.SUBDOMAIN_ENUM, order, exit_code=0, validate_result=False
    )
    registry = PluginRegistry()
    registry.register(plugin)
    engine = PipelineEngine(registry, Scheduler(max_concurrent=4))
    ctx = make_ctx()

    await engine.run(ctx)

    assert plugin.run_count == 1
    assert not ctx.repos.checkpoints.is_done(PipelineStage.SUBDOMAIN_ENUM, "distrustful")


@pytest.mark.asyncio
async def test_ready_stage_does_not_wait_for_unrelated_slow_stage(make_ctx) -> None:
    # DNS_RESOLUTION depends only on SUBDOMAIN_ENUM. With per-stage readiness it must start
    # as soon as subfinder finishes — NOT wait for the unrelated, slow WHOIS_DNS_INTEL
    # stage that shares the first wave. (Under the old wave model dnsx would block on it.)
    order: list[str] = []
    times: dict[str, float] = {}
    registry = PluginRegistry()
    registry.register(
        RecordingPlugin(
            "whois", PipelineStage.WHOIS_DNS_INTEL, order, delay=0.25, timings=times
        )
    )
    registry.register(
        RecordingPlugin("subfinder", PipelineStage.SUBDOMAIN_ENUM, order, timings=times)
    )
    registry.register(
        RecordingPlugin("dnsx", PipelineStage.DNS_RESOLUTION, order, timings=times)
    )
    engine = PipelineEngine(registry, Scheduler(max_concurrent=4))
    ctx = make_ctx()

    await engine.run(ctx)

    assert times["dnsx_start"] < times["whois_end"]


@pytest.mark.asyncio
async def test_cleanup_runs_on_success_and_failure(make_ctx) -> None:
    # cleanup() must run whether the plugin succeeded or raised, so nothing leaks.
    order: list[str] = []
    cleaned: list[str] = []
    registry = PluginRegistry()
    registry.register(
        RecordingPlugin("ok", PipelineStage.SUBDOMAIN_ENUM, order, cleanup_log=cleaned)
    )
    registry.register(
        RecordingPlugin(
            "boom", PipelineStage.SUBDOMAIN_ENUM, order, should_fail=True, cleanup_log=cleaned
        )
    )
    engine = PipelineEngine(registry, Scheduler(max_concurrent=4))
    ctx = make_ctx()

    await engine.run(ctx)

    assert "ok" in cleaned  # cleanup ran after a successful plugin
    assert "boom" in cleaned  # cleanup ran even though the plugin raised


class _TimeoutUrlPlugin(Plugin[str]):
    """A URL-collection-style plugin that 'times out' but streamed output, mirroring gau:
    validate() accepts a partial timeout and report() keeps whatever was parsed."""

    def __init__(self, name: str, items: int, order: list[str]) -> None:
        self.name = name
        self.stage = PipelineStage.URL_COLLECTION
        self.requires_binary = None
        self.timeout_seconds = 5
        self.max_retries = 0
        self.weight = 1
        self._items = items
        self._order = order

    def prepare(self, ctx: ScanContext) -> Command | None:
        return Command(plugin_name=self.name, argv=["true"])

    async def run(self, command: Command, ctx: ScanContext) -> RawOutput:
        self._order.append(self.name)
        return RawOutput(
            plugin_name=self.name, log_path=ctx.workspace.raw_log_path(self.name),
            exit_code=-1, duration_seconds=0.01, line_count=self._items, timed_out=True,
        )

    def validate(self, raw: RawOutput) -> bool:
        return raw.timed_out and raw.line_count > 0

    def parse(self, raw: RawOutput) -> Iterator[Any]:
        return iter(range(self._items))

    def report(self, parsed: Iterable[Any], ctx: ScanContext) -> int:
        return sum(1 for _ in parsed)

    def timeout_hint(self) -> str | None:
        return "reproduce with: some-tool <domain>"


@pytest.mark.asyncio
async def test_partial_timeout_is_kept_and_recorded_as_success(make_ctx) -> None:
    order: list[str] = []
    registry = PluginRegistry()
    registry.register(_TimeoutUrlPlugin("slow-urls", items=7, order=order))
    engine = PipelineEngine(registry, Scheduler(max_concurrent=4))
    ctx = make_ctx()

    await engine.run(ctx)

    # The timed-out-but-streamed plugin is a partial SUCCESS: its 7 items are kept and it is
    # checkpointed done (not retried), with an honest note about the partial result.
    assert ctx.repos.checkpoints.is_done(PipelineStage.URL_COLLECTION, "slow-urls")
    run = next(r for r in ctx.repos.plugin_runs.list_all() if r["plugin_name"] == "slow-urls")
    assert run["status"] == "success"
    assert run["output_lines"] == 7
    assert "partial result" in str(run["error_message"])
    assert "reproduce with" in str(run["error_message"])


@pytest.mark.asyncio
async def test_hanging_tool_does_not_erase_sibling_results(make_ctx) -> None:
    # One URL tool times out with zero output (genuine failure); a sibling that streamed
    # output still keeps its results — a hanging tool cannot erase another's haul.
    order: list[str] = []
    registry = PluginRegistry()
    registry.register(_TimeoutUrlPlugin("good-urls", items=5, order=order))
    registry.register(_TimeoutUrlPlugin("dead-urls", items=0, order=order))  # 0 → genuine fail
    engine = PipelineEngine(registry, Scheduler(max_concurrent=4))
    ctx = make_ctx()

    await engine.run(ctx)

    runs = {r["plugin_name"]: r for r in ctx.repos.plugin_runs.list_all()}
    assert runs["good-urls"]["status"] == "success" and runs["good-urls"]["output_lines"] == 5
    assert runs["dead-urls"]["status"] in ("failed", "timed_out")
    assert ctx.repos.checkpoints.is_done(PipelineStage.URL_COLLECTION, "good-urls")
    assert not ctx.repos.checkpoints.is_done(PipelineStage.URL_COLLECTION, "dead-urls")


@pytest.mark.asyncio
async def test_prepare_none_skip_records_reason(make_ctx) -> None:
    class _NoInput(RecordingPlugin):
        def prepare(self, ctx: ScanContext) -> Command | None:
            return None

        def skip_reason(self, ctx: ScanContext) -> str:
            return "no live hosts detected (httpx found none)"

    order: list[str] = []
    registry = PluginRegistry()
    registry.register(_NoInput("downstream", PipelineStage.URL_COLLECTION, order))
    engine = PipelineEngine(registry, Scheduler(max_concurrent=4))
    ctx = make_ctx()

    await engine.run(ctx)

    run = next(r for r in ctx.repos.plugin_runs.list_all() if r["plugin_name"] == "downstream")
    assert run["status"] == "skipped"
    assert run["error_message"] == "no live hosts detected (httpx found none)"
