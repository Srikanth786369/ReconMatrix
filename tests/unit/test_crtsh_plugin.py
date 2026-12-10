"""crt.sh resilience: retry with backoff, JSON-endpoint fallback, and graceful failure.

``_fetch`` is stubbed with a call-ordered response script and ``asyncio.sleep`` is
neutered, so these exercise the retry/fallback state machine without any network or real
backoff delay.
"""

from __future__ import annotations

import urllib.error
from pathlib import Path
from types import SimpleNamespace

import pytest

import reconmatrix.plugins.subdomain.crtsh as crtsh
from reconmatrix.application.plugins.result import Command
from reconmatrix.core.domain.target import Target
from reconmatrix.plugins.subdomain.amass import AmassPlugin
from reconmatrix.plugins.subdomain.assetfinder import AssetfinderPlugin
from reconmatrix.plugins.subdomain.crtsh import CrtShPlugin
from reconmatrix.plugins.subdomain.findomain import FindomainPlugin
from reconmatrix.plugins.subdomain.subfinder import SubfinderPlugin


@pytest.mark.parametrize(
    "plugin",
    [CrtShPlugin(), SubfinderPlugin(), AssetfinderPlugin(), FindomainPlugin(), AmassPlugin()],
)
def test_subdomain_enum_gated_on_wildcard_scope(plugin: object) -> None:
    # Bare domain = single-host scope → subdomain enumeration is skipped with a clear reason.
    bare = SimpleNamespace(target=Target.from_string("example.com"), config=None)
    assert plugin.prepare(bare) is None
    assert "single-host" in plugin.skip_reason(bare)
    # Wildcard scope → the enumeration command is produced.
    wild = SimpleNamespace(target=Target.from_string("*.example.com"), config=None)
    assert plugin.prepare(wild) is not None


_BODY = b'[{"name_value": "api.example.com\\nwww.example.com"}]'


def _ctx(tmp_path: Path) -> SimpleNamespace:
    workspace = SimpleNamespace(raw_log_path=lambda name: tmp_path / f"{name}.log")
    return SimpleNamespace(workspace=workspace)


def _install(monkeypatch: pytest.MonkeyPatch, script: list[object]) -> list[str]:
    """Stub _fetch to return/raise successive items from ``script`` in call order, and
    make backoff instant. Returns the list that records each requested URL."""
    responses = iter(script)
    calls: list[str] = []

    def fake_fetch(url: str, timeout: float) -> tuple[int, bytes]:
        calls.append(url)
        item = next(responses)
        if isinstance(item, Exception):
            raise item
        return item  # type: ignore[return-value]

    async def no_sleep(_seconds: float) -> None:
        return None

    monkeypatch.setattr(crtsh, "_fetch", fake_fetch)
    monkeypatch.setattr(crtsh.asyncio, "sleep", no_sleep)
    return calls


async def _run(tmp_path: Path):
    plugin = CrtShPlugin()
    raw = await plugin.run(Command(plugin_name="crtsh", argv=["example.com"]), _ctx(tmp_path))
    return plugin, raw


@pytest.mark.asyncio
async def test_primary_success_no_fallback(tmp_path, monkeypatch) -> None:
    calls = _install(monkeypatch, [(200, _BODY)])
    plugin, raw = await _run(tmp_path)
    assert raw.succeeded
    assert len(calls) == 1  # first endpoint answered, no fallback needed
    assert {s.name for s in plugin.parse(raw)} == {"api.example.com", "www.example.com"}


@pytest.mark.asyncio
async def test_falls_back_to_next_endpoint_on_persistent_502(tmp_path, monkeypatch) -> None:
    # First endpoint 502s through all its retries (3 attempts), second endpoint answers.
    calls = _install(monkeypatch, [(502, b""), (502, b""), (502, b""), (200, _BODY)])
    plugin, raw = await _run(tmp_path)
    assert raw.succeeded
    assert len(calls) == 4
    assert "exclude=expired" in calls[-1]  # the second (lighter) query variant
    assert {s.name for s in plugin.parse(raw)} == {"api.example.com", "www.example.com"}


@pytest.mark.asyncio
async def test_transient_502_then_success_same_endpoint(tmp_path, monkeypatch) -> None:
    calls = _install(monkeypatch, [(502, b""), (200, _BODY)])
    _plugin, raw = await _run(tmp_path)
    assert raw.succeeded
    assert raw.retries >= 1
    assert len(calls) == 2  # recovered on the first endpoint, never fell back


@pytest.mark.asyncio
async def test_non_retryable_status_fails_endpoint_fast(tmp_path, monkeypatch) -> None:
    # A 400 is permanent for this query: don't retry it, fall straight through to the next.
    calls = _install(monkeypatch, [(400, b""), (200, _BODY)])
    _plugin, raw = await _run(tmp_path)
    assert raw.succeeded
    assert len(calls) == 2  # 400 endpoint hit once (no retries), then the fallback


@pytest.mark.asyncio
async def test_network_error_then_recovers(tmp_path, monkeypatch) -> None:
    calls = _install(monkeypatch, [urllib.error.URLError("conn reset"), (200, _BODY)])
    _plugin, raw = await _run(tmp_path)
    assert raw.succeeded
    assert len(calls) == 2


@pytest.mark.asyncio
async def test_all_endpoints_unavailable_fails_gracefully(tmp_path, monkeypatch) -> None:
    # Every variant 502s on every attempt: 3 endpoints x 3 attempts = 9 calls.
    calls = _install(monkeypatch, [(502, b"")] * 9)
    plugin, raw = await _run(tmp_path)
    assert not raw.succeeded
    assert raw.exit_code == 502  # last status surfaced for the audit record
    assert len(calls) == 9
    assert list(plugin.parse(raw)) == []  # nothing parsed, but no exception raised
