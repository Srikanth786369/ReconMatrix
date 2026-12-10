"""Unit tests for ``RawOutput.combine`` — the honest fan-out aggregator that stops
per-target plugins (nmap, wafw00f, gowitness, feroxbuster, ip-enrichment, dig) from
reporting a hardcoded ``exit_code=0`` and being checkpointed as SUCCESS despite every
sub-run having failed.
"""

from __future__ import annotations

from pathlib import Path

from reconmatrix.application.plugins.result import RawOutput


def _sub(exit_code: int, *, timed_out: bool = False, retries: int = 0) -> RawOutput:
    return RawOutput(
        plugin_name="sub",
        log_path=Path("/tmp/sub.log"),
        exit_code=exit_code,
        duration_seconds=1.0,
        line_count=0,
        retries=retries,
        timed_out=timed_out,
    )


def _combine(results: list[RawOutput]) -> RawOutput:
    return RawOutput.combine(
        "fanout", Path("/tmp/combined.log"), results, line_count=7, duration_seconds=3.5
    )


def test_empty_fanout_is_success() -> None:
    # No targets to fan out over is "nothing to do", never a failure.
    combined = _combine([])
    assert combined.succeeded
    assert combined.exit_code == 0
    assert not combined.timed_out


def test_all_succeeded_is_success() -> None:
    combined = _combine([_sub(0), _sub(0)])
    assert combined.succeeded
    assert combined.exit_code == 0


def test_partial_success_is_success() -> None:
    # At least one sub-run succeeded: partial recon data is still worth keeping, and the
    # plugin must be checkpointed as done so resume doesn't re-run it.
    combined = _combine([_sub(1), _sub(0), _sub(2)])
    assert combined.succeeded
    assert combined.exit_code == 0


def test_all_failed_is_failure_with_representative_exit_code() -> None:
    combined = _combine([_sub(3), _sub(4)])
    assert not combined.succeeded
    assert combined.exit_code == 3  # first non-zero exit code, not a hardcoded 0


def test_all_failed_all_timed_out_reports_timeout() -> None:
    combined = _combine([_sub(-1, timed_out=True), _sub(-1, timed_out=True)])
    assert not combined.succeeded
    assert combined.timed_out


def test_all_failed_mixed_reason_is_not_reported_as_timeout() -> None:
    # One timed out, one exited non-zero: the failure isn't purely a timeout, so it's a
    # generic failure (not TIMED_OUT) — the orchestrator picks the status from this.
    combined = _combine([_sub(-1, timed_out=True), _sub(5)])
    assert not combined.succeeded
    assert not combined.timed_out


def test_retries_are_summed() -> None:
    combined = _combine([_sub(0, retries=1), _sub(1, retries=2)])
    assert combined.retries == 3


def test_line_count_and_duration_are_passed_through() -> None:
    combined = _combine([_sub(0)])
    assert combined.line_count == 7
    assert combined.duration_seconds == 3.5
    assert combined.plugin_name == "fanout"
