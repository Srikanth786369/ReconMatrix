"""Scope gate for next-stage scanners.

A next-stage scanner must never send a request to a host outside the recon pass's
authorised scope — even if a tool it drives (nuclei, sqlmap, …) emits a URL at an
unrelated host. This module is the single boundary check every scanner calls.
"""

from __future__ import annotations

import fnmatch
from urllib.parse import urlparse

from reconmatrix.nextstage.loader import ReconScope


class ScopeGate:
    """Decides whether a URL is in-scope. Thread-safe (stateless lookups)."""

    __slots__ = ("_roots", "_wildcards", "_excludes")

    def __init__(self, scope: ReconScope) -> None:
        self._roots = tuple(d.lower().lstrip(".") for d in scope.root_domains)
        self._wildcards = tuple(d.lower().lstrip(".") for d in scope.wildcard_domains)
        # fnmatch-style patterns from excluded_patterns. Match case-insensitively
        # against the lowercased hostname.
        self._excludes = tuple(p.lower() for p in scope.excluded_patterns)

    def host_in_scope(self, host: str) -> bool:
        host = (host or "").lower().strip().rstrip(".")
        if not host:
            return False
        # Explicit excludes win: any match → out of scope.
        for pattern in self._excludes:
            if fnmatch.fnmatchcase(host, pattern):
                return False
        # Exact match against any root domain.
        if host in self._roots:
            return True
        # Subdomain match against a wildcard-authorised root.
        return any(host == root or host.endswith("." + root) for root in self._wildcards)

    def url_in_scope(self, url: str) -> bool:
        try:
            parsed = urlparse(url)
        except ValueError:
            return False
        if parsed.scheme not in ("http", "https"):
            return False
        return self.host_in_scope(parsed.hostname or "")

    def filter_urls(self, urls: list[str]) -> list[str]:
        """Return only the URLs that survive the scope gate, preserving order."""
        return [u for u in urls if self.url_in_scope(u)]
