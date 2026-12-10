from __future__ import annotations

from reconmatrix.application.services.scope_matcher import (
    ScopeMatcher,
    filter_in_scope_subdomains,
)
from reconmatrix.core.domain.subdomain import Subdomain
from reconmatrix.core.domain.target import Scope


def _scope(**overrides: object) -> Scope:
    defaults: dict[str, object] = {
        "root_domains": ["example.com"],
        "wildcard_domains": {"example.com"},
    }
    defaults.update(overrides)
    return Scope(**defaults)  # type: ignore[arg-type]


def test_exact_root_and_subdomains_are_in_scope() -> None:
    matcher = ScopeMatcher(_scope())
    assert matcher.is_in_scope("example.com")
    assert matcher.is_in_scope("www.example.com")
    assert matcher.is_in_scope("a.b.example.com")


def test_substring_lookalike_is_not_in_scope() -> None:
    """A tool matching 'testexample.com' instead of 'example.com' must be rejected —
    this is the real bug the scope filter was added to catch."""
    matcher = ScopeMatcher(_scope())
    assert not matcher.is_in_scope("m.testexample.com")
    assert not matcher.is_in_scope("notexample.com")


def test_non_wildcard_root_rejects_subdomains() -> None:
    matcher = ScopeMatcher(_scope(wildcard_domains=set()))
    assert matcher.is_in_scope("example.com")
    assert not matcher.is_in_scope("www.example.com")


def test_excluded_pattern_always_wins() -> None:
    matcher = ScopeMatcher(_scope(excluded_patterns=["internal.*"]))
    assert not matcher.is_in_scope("internal.example.com")


def test_filter_in_scope_subdomains_drops_out_of_scope_entries() -> None:
    scope = _scope()
    subdomains = [
        Subdomain(name="www.example.com", source_plugins={"assetfinder"}),
        Subdomain(name="m.testexample.com", source_plugins={"assetfinder"}),
    ]
    kept = list(filter_in_scope_subdomains(subdomains, scope))
    assert [s.name for s in kept] == ["www.example.com"]
