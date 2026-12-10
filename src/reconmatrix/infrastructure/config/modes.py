"""Scan-mode profiles: the concrete tuning each :class:`~reconmatrix.core.enums.ScanMode`
resolves to.

A profile carries the *scan-wide, plugin-agnostic* levers the framework applies
centrally — a global subprocess timeout multiplier and the process-concurrency ceiling —
so switching mode changes the whole scan's behaviour without every plugin having to know
about modes. ``NORMAL`` is defined to preserve the historical behaviour exactly (1.0x
timeouts, the configured concurrency), so existing scans are unaffected by this addition.

Per-tool, discovery-scope levers (passive vs active sources, wordlist size, crawl depth)
are layered on by the individual plugin modules that consume them; those modules extend
this profile with the extra fields they need rather than the framework guessing them
here.
"""

from __future__ import annotations

from dataclasses import dataclass

from reconmatrix.core.enums import ScanMode

# How much FAST speeds up / DEEP slows down the per-subprocess timeout, and how FAST
# widens the concurrency ceiling. Kept small and explicit — recon reliability matters
# more than shaving every second, and RAM stays bounded.
_TIMEOUT_MULTIPLIER: dict[ScanMode, float] = {
    ScanMode.FAST: 0.5,
    ScanMode.NORMAL: 1.0,
    ScanMode.DEEP: 3.0,
    # Aggressive: give big-org amass / nmap / feroxbuster runs the full headroom they
    # need. 5x NORMAL — amass's 300s timeout_seconds becomes 1500s, which is what the
    # 35+ run analysis showed it needs on getdbt.com-sized orgs.
    ScanMode.AGGRESSIVE: 5.0,
}
_CONCURRENCY_BONUS: dict[ScanMode, int] = {
    ScanMode.FAST: 5,
    ScanMode.NORMAL: 0,
    ScanMode.DEEP: 0,
    # Aggressive widens the process-concurrency ceiling meaningfully. The rate governor
    # still throttles per-host on 429/WAF, so extra concurrency only spends itself on
    # hosts that are behaving.
    ScanMode.AGGRESSIVE: 10,
}


@dataclass(frozen=True, slots=True)
class ModeProfile:
    """Resolved, scan-wide tuning for one :class:`ScanMode`."""

    mode: ScanMode
    timeout_multiplier: float
    max_concurrent_processes: int


def profile_for(mode: ScanMode, base_concurrency: int) -> ModeProfile:
    """Resolve ``mode`` against the user's configured base concurrency.

    ``base_concurrency`` is ``Settings.concurrency.max_concurrent_processes`` — the
    mode adjusts *relative to* whatever the user configured, so an explicit concurrency
    setting is always honoured as the baseline. ``NORMAL`` returns exactly the base
    values (historical behaviour); ``FAST`` shortens timeouts and adds parallelism;
    ``DEEP`` lengthens timeouts.
    """
    concurrency = max(1, base_concurrency + _CONCURRENCY_BONUS[mode])
    return ModeProfile(
        mode=mode,
        timeout_multiplier=_TIMEOUT_MULTIPLIER[mode],
        max_concurrent_processes=concurrency,
    )
