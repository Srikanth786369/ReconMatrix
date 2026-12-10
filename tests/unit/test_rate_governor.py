"""Tests for the scan-scoped per-host rate governor."""

from __future__ import annotations

import time

from reconmatrix.application.services.rate_governor import RateGovernor


def test_default_decision_is_full_rate() -> None:
    gov = RateGovernor(default_rps=10)
    d = gov.decide("example.com")
    assert d.requests_per_second == 10
    assert d.sleep_before == 0
    assert d.throttled is False


def test_429_triggers_soft_cooldown() -> None:
    gov = RateGovernor(default_rps=10)
    gov.record("example.com", 429)
    d = gov.decide("example.com")
    assert d.throttled
    assert d.sleep_before > 0
    # Cool-down caps total RPS well below the default.
    assert d.requests_per_second < 10


def test_waf_block_cuts_rate_and_sets_long_sleep() -> None:
    gov = RateGovernor(default_rps=20)
    gov.mark_waf_block("example.com")
    d = gov.decide("example.com")
    assert d.throttled
    assert d.sleep_before >= 1
    assert d.requests_per_second < 1


def test_governor_is_host_scoped_case_insensitive() -> None:
    gov = RateGovernor(default_rps=5)
    gov.record("Example.COM", 429)
    # Case-normalised lookup — same host still carries the cool-down.
    assert gov.decide("example.com").throttled
    # Unrelated host unaffected.
    assert not gov.decide("other.test").throttled


def test_cooldown_expires() -> None:
    gov = RateGovernor(default_rps=10)
    gov.record("example.com", 429)
    # Manually expire the cool-down to avoid a real sleep.
    with gov._lock:  # type: ignore[attr-defined] - test-only white-box
        gov._hosts["example.com"].cool_until = time.monotonic() - 1
        gov._hosts["example.com"].samples.clear()
    d = gov.decide("example.com")
    assert not d.throttled


def test_snapshot_shape() -> None:
    gov = RateGovernor()
    gov.record("example.com", 200)
    gov.record("example.com", 429)
    snap = gov.snapshot()
    assert "example.com" in snap
    assert snap["example.com"]["samples"] == 2
    assert snap["example.com"]["waf_blocked"] is False
