"""Next-stage scanner lifecycle: injection-point dedup of the shared helper, and the
partial-on-timeout rule that keeps a streaming scanner's findings when it hits its cap.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

from reconmatrix.application.services.injection_dedup import (
    dedupe_by_injection_point,
    injection_signature,
)
from reconmatrix.nextstage.plugin_base import (
    NextStageContext,
    ScannerCommand,
    ScannerRaw,
    VulnScanner,
)
from reconmatrix.nextstage.plugins.dalfox import DalfoxScanner
from reconmatrix.nextstage.plugins.nuclei import NucleiScanner
from reconmatrix.nextstage.plugins.sqlmap import SqlMapScanner


def _raw(*, timed_out: bool, exit_code: int = 0, line_count: int = 3) -> ScannerRaw:
    return ScannerRaw(
        plugin_name="x",
        log_path=Path("/nonexistent/x.log"),
        exit_code=exit_code,
        duration_seconds=1.0,
        line_count=line_count,
        timed_out=timed_out,
    )


class _StrictScanner(VulnScanner):
    name = "strict"

    def prepare(self, ctx: NextStageContext) -> ScannerCommand | None:  # pragma: no cover
        return None

    def parse(self, raw: ScannerRaw, ctx: NextStageContext) -> Iterator:  # pragma: no cover
        return iter(())


def test_dedupe_collapses_value_variations_keeps_distinct_points() -> None:
    urls = [f"https://h.com/s?q=term{i}" for i in range(20)]
    urls += ["https://h.com/s?q=a&r=b", "https://h.com/other?id=1", "https://api.h.com/s?q=z"]
    deduped = dedupe_by_injection_point(urls)
    # /s?q= (20 variations) -> 1; /s?q=+r (distinct param set) -> 1; /other?id -> 1;
    # api.h.com/s?q -> 1 (distinct host). Four injection points total.
    assert len(deduped) == 4
    assert injection_signature("https://h.com/s?q=1") == ("h.com", "/s", ("q",))
    # Representative is deterministic (shortest, then lexicographic).
    assert "https://h.com/s?q=term0" in deduped


def test_timeout_is_failure_for_strict_scanner() -> None:
    scanner = _StrictScanner()
    assert scanner.keep_partial_on_timeout is False
    assert scanner.validate(_raw(timed_out=True)) is False
    # a clean run still validates on parsed output
    assert scanner.validate(_raw(timed_out=False, exit_code=0)) is True


def test_streaming_scanners_keep_partial_on_timeout() -> None:
    # dalfox / sqlmap / nuclei stream findings, so a timeout is a partial success, not a
    # failure — the orchestrator then parses and records whatever was found.
    for scanner in (DalfoxScanner(), SqlMapScanner(), NucleiScanner()):
        assert scanner.keep_partial_on_timeout is True
        assert scanner.validate(_raw(timed_out=True, exit_code=137)) is True
