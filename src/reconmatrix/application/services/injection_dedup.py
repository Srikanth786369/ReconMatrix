"""Injection-point deduplication, shared by the recon handoff exporter and the
next-stage injection scanners.

An injection scanner (sqlmap, dalfox, commix, …) tests a *parameter*, not its value, so
``?id=1`` and ``?id=2`` are the same test. Collapsing a crawl's value-variations to one
representative per injection point — the (host, path, set-of-parameter-names) triple —
keeps identical coverage while cutting scanner workload by orders of magnitude.
"""

from __future__ import annotations

from collections.abc import Iterable
from urllib.parse import parse_qsl, urlsplit

InjectionSignature = tuple[str, str, tuple[str, ...]]


def injection_signature(url: str) -> InjectionSignature:
    """The (host, path, sorted parameter names) that identifies a URL's injection point."""
    parts = urlsplit(url)
    param_names = tuple(
        sorted({k for k, _ in parse_qsl(parts.query, keep_blank_values=True)})
    )
    return (parts.netloc.lower(), parts.path, param_names)


def dedupe_by_injection_point(urls: Iterable[str]) -> list[str]:
    """Return one representative URL per injection point, dropping value-variations.

    The representative is chosen deterministically (shortest URL, then lexicographic) so
    repeated runs produce identical output. Input order is otherwise preserved: results
    come back sorted by their representative for stable files and diffs.
    """
    best: dict[InjectionSignature, str] = {}
    for raw in urls:
        signature = injection_signature(raw)
        current = best.get(signature)
        if current is None or (len(raw), raw) < (len(current), current):
            best[signature] = raw
    return sorted(best.values())
