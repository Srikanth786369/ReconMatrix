"""Scan-mode profile resolution and Settings integration.

The load-bearing guarantee here is that ``NORMAL`` reproduces the historical behaviour
exactly (1.0x timeouts, the configured concurrency), so adding scan modes doesn't change
any existing scan.
"""

from __future__ import annotations

from reconmatrix.core.enums import ScanMode
from reconmatrix.infrastructure.config.modes import profile_for
from reconmatrix.infrastructure.config.settings import Settings


def test_normal_mode_preserves_base_values() -> None:
    profile = profile_for(ScanMode.NORMAL, base_concurrency=10)
    assert profile.timeout_multiplier == 1.0
    assert profile.max_concurrent_processes == 10


def test_fast_mode_shortens_timeouts_and_adds_parallelism() -> None:
    profile = profile_for(ScanMode.FAST, base_concurrency=10)
    assert profile.timeout_multiplier < 1.0
    assert profile.max_concurrent_processes > 10


def test_deep_mode_lengthens_timeouts() -> None:
    profile = profile_for(ScanMode.DEEP, base_concurrency=10)
    assert profile.timeout_multiplier > 1.0
    assert profile.max_concurrent_processes >= 1


def test_profile_respects_configured_base_concurrency() -> None:
    # The mode adjusts relative to whatever the user configured, never a hardcoded base.
    profile = profile_for(ScanMode.NORMAL, base_concurrency=3)
    assert profile.max_concurrent_processes == 3


def test_concurrency_never_drops_below_one() -> None:
    profile = profile_for(ScanMode.DEEP, base_concurrency=1)
    assert profile.max_concurrent_processes >= 1


def test_settings_default_mode_is_normal() -> None:
    settings = Settings()
    assert settings.scan_mode == ScanMode.NORMAL
    assert settings.mode_profile.timeout_multiplier == 1.0
    assert settings.mode_profile.max_concurrent_processes == (
        settings.concurrency.max_concurrent_processes
    )


def test_settings_mode_profile_follows_explicit_mode() -> None:
    settings = Settings(scan_mode=ScanMode.DEEP)
    assert settings.mode_profile.mode == ScanMode.DEEP
    assert settings.mode_profile.timeout_multiplier > 1.0
