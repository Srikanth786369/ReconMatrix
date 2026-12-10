"""Tests for the next-stage scope gate."""

from __future__ import annotations

from reconmatrix.nextstage.loader import ReconScope
from reconmatrix.nextstage.scope import ScopeGate


def _scope(**overrides) -> ReconScope:
    base = {
        "root_domains": ["example.com"],
        "wildcard_domains": ["example.com"],
        "excluded_patterns": [],
    }
    base.update(overrides)
    return ReconScope(**base)


def test_root_domain_in_scope() -> None:
    g = ScopeGate(_scope())
    assert g.url_in_scope("https://example.com/")
    assert g.url_in_scope("https://example.com/path")


def test_subdomain_in_wildcard_scope() -> None:
    g = ScopeGate(_scope())
    assert g.url_in_scope("https://api.example.com/x")


def test_unrelated_host_rejected() -> None:
    g = ScopeGate(_scope())
    assert not g.url_in_scope("https://evil.com/")
    assert not g.url_in_scope("https://example.com.evil.com/")


def test_exclude_pattern_wins() -> None:
    g = ScopeGate(_scope(excluded_patterns=["*.internal.example.com"]))
    assert not g.url_in_scope("https://ops.internal.example.com/")
    assert g.url_in_scope("https://api.example.com/")


def test_non_http_scheme_rejected() -> None:
    g = ScopeGate(_scope())
    assert not g.url_in_scope("file:///etc/passwd")
    assert not g.url_in_scope("javascript:alert(1)")


def test_filter_urls_preserves_order() -> None:
    g = ScopeGate(_scope())
    urls = [
        "https://example.com/a",
        "https://evil.com/x",
        "https://api.example.com/b",
    ]
    assert g.filter_urls(urls) == ["https://example.com/a", "https://api.example.com/b"]


def test_default_scanners_registers_everything() -> None:
    from reconmatrix.nextstage.plugins import default_scanners

    scanners = default_scanners()
    names = {s.name for s in scanners}
    assert "cors-misconfig" in names
    assert "jwt-inspect" in names
    assert "open-redirect" in names
    assert "graphql-introspection" in names
    assert "nuclei" in names
    assert "sqlmap" in names
    assert "dalfox" in names
