"""Adaptive per-host rate governor.

Two jobs:

1. Give every HTTP-making plugin a shared place to record what the target host just did
   (HTTP status, soft-block signal from a WAF plugin) so a 429 raised by crt.sh teaches
   the whole scan to slow down against that host — not just the plugin that saw it.
2. Expose that state as a small, deterministic *budget* each plugin can read before it
   issues another burst of requests: a recommended ``requests/second`` cap and, when
   the host is in cool-down, a sleep interval. The governor is advisory (it never kills
   a request); plugins choose how to apply it (feroxbuster via ``--rate-limit``, the
   crt.sh client via ``asyncio.sleep``, etc.).

Why not a global mutex / semaphore? Because the orchestrator already has one. The
governor is the *polite* layer: it answers "how fast *should* I go?" so we don't get
blocked, and it narrows automatically when the host complains. It assumes nothing about
the transport (urllib, httpx, raw subprocess) — plugins read a number and respect it.

No evasion: this never rotates User-Agent, IP, or path to dodge a block. On a hard WAF
signal we *slow down*, we never try to sneak past.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass, field


@dataclass
class _HostState:
    """Rolling stats for a single host. Keyed by registered domain upstream."""

    # Up to ``_WINDOW_SECONDS`` worth of (timestamp, status_code) tuples so decisions
    # ride on recent behaviour, not the whole scan.
    samples: deque[tuple[float, int]] = field(default_factory=lambda: deque(maxlen=200))
    # Monotonic timestamp until which the host is in soft cool-down (penalty for 429 /
    # WAF block). While in cool-down the governor returns a tiny budget and a non-zero
    # sleep hint, so callers back off deterministically.
    cool_until: float = 0.0
    # Hard block (WAF detected + obvious ban page like Cloudflare 1015 / Akamai Access
    # Denied). Plugins should treat this as "stop active probing of this host for the
    # rest of the scan"; the governor halves budgets and sets a long sleep hint.
    waf_blocked: bool = False


@dataclass(frozen=True, slots=True)
class RateDecision:
    """What the governor recommends for the next burst of requests."""

    requests_per_second: float  # per-host RPS cap; 0 means "do not send any now"
    sleep_before: float  # seconds to sleep *before* the next request (0 if none)
    throttled: bool  # True iff the governor lowered RPS below the configured ceiling
    reason: str  # short human-readable explanation (shown in plugin logs on demand)


class RateGovernor:
    """Thread-safe, scan-scoped per-host rate advisor. One instance per scan.

    The governor is *advisory*: plugins call :meth:`decide` to read the current
    per-host RPS budget and :meth:`record` to report what the host just did. All state
    lives in memory for the scan — it is intentionally not persisted (next scan should
    start fresh, since network conditions change).

    Thresholds are conservative on purpose. The point is to never trip a WAF for free,
    while still letting fast tools (feroxbuster, naabu) push when the host is quiet.
    """

    _WINDOW_SECONDS: float = 30.0
    # If more than this fraction of the last window is 429/5xx, cool the host down.
    _ERROR_THRESHOLD: float = 0.15
    _SOFT_COOLDOWN_SECONDS: float = 20.0
    _WAF_COOLDOWN_SECONDS: float = 120.0
    # Floor the governor won't throttle below: one request every 2 seconds. A plugin
    # that genuinely needs 0 QPS should check ``decision.requests_per_second == 0``
    # and stop; the governor never returns < _FLOOR_RPS for a non-blocked host.
    _FLOOR_RPS: float = 0.5

    def __init__(self, default_rps: float = 10.0, respect_waf: bool = True) -> None:
        """
        ``default_rps`` — the per-host ceiling when the host is behaving. Plugins apply
        it as a cap, not a floor (you may request fewer if your tool is slower).

        ``respect_waf`` — if True (default), a WAF hard block cuts the host budget
        aggressively and keeps it cut for the rest of the scan. Set False only when the
        caller has explicit authorization to continue despite a WAF signal (recon only;
        there is no "evade" mode).
        """
        self._default_rps = max(0.5, float(default_rps))
        self._respect_waf = respect_waf
        self._hosts: dict[str, _HostState] = {}
        self._lock = threading.Lock()

    def record(self, host: str, status: int) -> None:
        """Note an HTTP status code the host just returned.

        Plugins are expected to call this on every response (success or failure) against
        the host. The host key is case-insensitive; the governor normalises it.
        """
        now = time.monotonic()
        key = host.lower()
        with self._lock:
            state = self._hosts.setdefault(key, _HostState())
            state.samples.append((now, int(status)))
            self._trim_locked(state, now)
            # Trigger / extend a soft cool-down on rate limiting or persistent 5xx.
            if status in (429, 503):
                state.cool_until = max(
                    state.cool_until, now + self._SOFT_COOLDOWN_SECONDS
                )
            elif self._error_rate_locked(state) >= self._ERROR_THRESHOLD:
                state.cool_until = max(
                    state.cool_until, now + self._SOFT_COOLDOWN_SECONDS / 2
                )

    def mark_waf_block(self, host: str) -> None:
        """Record a hard WAF/anti-bot block (e.g. Cloudflare 1015, Akamai Access Denied,
        wafw00f positive + 403 fingerprint). Plugins read this via :meth:`decide`.
        """
        now = time.monotonic()
        key = host.lower()
        with self._lock:
            state = self._hosts.setdefault(key, _HostState())
            state.waf_blocked = True
            state.cool_until = max(
                state.cool_until, now + self._WAF_COOLDOWN_SECONDS
            )

    def decide(self, host: str) -> RateDecision:
        """Return the current rate recommendation for ``host``."""
        now = time.monotonic()
        key = host.lower()
        with self._lock:
            state = self._hosts.get(key)
            if state is None:
                return RateDecision(
                    requests_per_second=self._default_rps,
                    sleep_before=0.0,
                    throttled=False,
                    reason="no history",
                )
            self._trim_locked(state, now)
            if state.waf_blocked and self._respect_waf:
                # Severe throttle. Non-zero so a polling plugin (like a WAF rechecker)
                # can still probe once a cool-down to see if the block lifted.
                remaining = max(0.0, state.cool_until - now)
                return RateDecision(
                    requests_per_second=max(self._FLOOR_RPS / 2, 0.1),
                    sleep_before=min(remaining, 10.0),
                    throttled=True,
                    reason=f"waf block, cooldown {int(remaining)}s left",
                )
            if state.cool_until > now:
                remaining = state.cool_until - now
                return RateDecision(
                    requests_per_second=max(self._FLOOR_RPS, self._default_rps / 10),
                    sleep_before=min(remaining, 5.0),
                    throttled=True,
                    reason=f"soft cool-down, {int(remaining)}s left",
                )
            err_rate = self._error_rate_locked(state)
            if err_rate >= self._ERROR_THRESHOLD / 2:
                # Mild slowdown: halve the budget.
                return RateDecision(
                    requests_per_second=max(self._FLOOR_RPS, self._default_rps / 2),
                    sleep_before=0.0,
                    throttled=True,
                    reason=f"error rate {err_rate:.0%}",
                )
            return RateDecision(
                requests_per_second=self._default_rps,
                sleep_before=0.0,
                throttled=False,
                reason="healthy",
            )

    def snapshot(self) -> dict[str, dict[str, float | bool]]:
        """Debug view of the governor state (used by the HTML report / tests)."""
        now = time.monotonic()
        out: dict[str, dict[str, float | bool]] = {}
        with self._lock:
            for host, state in self._hosts.items():
                self._trim_locked(state, now)
                out[host] = {
                    "samples": len(state.samples),
                    "error_rate": self._error_rate_locked(state),
                    "waf_blocked": state.waf_blocked,
                    "cooldown_remaining": max(0.0, state.cool_until - now),
                }
        return out

    # --- internals (caller must hold _lock) ---------------------------------
    def _trim_locked(self, state: _HostState, now: float) -> None:
        cutoff = now - self._WINDOW_SECONDS
        while state.samples and state.samples[0][0] < cutoff:
            state.samples.popleft()

    def _error_rate_locked(self, state: _HostState) -> float:
        if not state.samples:
            return 0.0
        errors = sum(
            1 for _, s in state.samples if s == 429 or 500 <= s <= 599 or s == 403
        )
        return errors / len(state.samples)
