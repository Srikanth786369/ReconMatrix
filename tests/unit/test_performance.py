"""Phase 14 performance: adaptive concurrency (CPU/RAM autodetect + RAM-ceiling
enforcement) and the shared cached HTTP client (double-fetch elimination)."""

from __future__ import annotations

from reconmatrix.application.services import http_client
from reconmatrix.application.services.http_client import HttpResponse
from reconmatrix.application.services.system_resources import (
    auto_concurrency,
    resolve_concurrency,
)
from reconmatrix.infrastructure.config.settings import Settings


def test_auto_concurrency_scales_with_cpu_and_caps() -> None:
    # IO-bound → ~2x CPU, capped by RAM and the hard ceiling
    assert auto_concurrency(cpu=4, ram_mb=16000) == 8
    assert auto_concurrency(cpu=32, ram_mb=64000) == 32  # hard max
    assert auto_concurrency(cpu=8, ram_mb=600) == 4  # RAM-limited (600//150)


def test_resolve_concurrency_honours_explicit_and_enforces_ram() -> None:
    # explicit positive value honoured (default 10 → still 10 with generous RAM)
    assert resolve_concurrency(10, 2048, cpu=4, ram_mb=8192) == 10
    # 0 = auto
    assert resolve_concurrency(0, 8192, cpu=4, ram_mb=8192) == 8
    # RAM ceiling caps even a large explicit value (memory-limit enforcement)
    assert resolve_concurrency(100, 300, cpu=8, ram_mb=8192) == 2


def test_settings_default_concurrency_preserves_historical_behaviour() -> None:
    # default max_concurrent_processes=10, max_ram_mb=2048 → still 10 (no regression)
    settings = Settings()
    assert settings.resolved_concurrency == 10
    assert settings.mode_profile.max_concurrent_processes == 10


def test_http_client_caches_and_dedups(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    http_client.clear_cache()
    calls: list[str] = []

    def fake(url: str, timeout: float, max_bytes: int, user_agent: str) -> HttpResponse:
        calls.append(url)
        return HttpResponse(
            url=url, status=200, content_type="application/javascript",
            headers={}, body="var x=1;", cached_bytes=max_bytes,
        )

    monkeypatch.setattr(http_client, "_do_fetch", fake)

    a = http_client.fetch("https://x/app.js", max_bytes=1000)
    b = http_client.fetch("https://x/app.js", max_bytes=1000)  # second plugin, same URL
    assert a is not None and b is not None
    assert a.from_cache is False and b.from_cache is True
    assert calls == ["https://x/app.js"]  # fetched once, not twice
    hits, misses = http_client.cache_stats()
    assert hits == 1 and misses == 1


def test_http_client_fetch_text_none_on_error_status(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    http_client.clear_cache()

    def fake(url: str, timeout: float, max_bytes: int, user_agent: str) -> HttpResponse:
        return HttpResponse(url=url, status=404, content_type="", headers={}, body="nope",
                            cached_bytes=max_bytes)

    monkeypatch.setattr(http_client, "_do_fetch", fake)
    assert http_client.fetch_text("https://x/missing") is None


def test_http_client_network_error_returns_none(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    http_client.clear_cache()
    monkeypatch.setattr(http_client, "_do_fetch", lambda *a, **k: None)
    assert http_client.fetch("https://x/down") is None
    assert http_client.fetch_text("https://x/down") is None
