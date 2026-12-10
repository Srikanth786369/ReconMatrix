"""Scope safety: malformed targets are rejected up front, and no plugin can store (and so
later probe) a URL whose host is outside the authorized scope."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from reconmatrix.application.services.normalizer import normalize_url
from reconmatrix.application.services.scope_matcher import ScopeMatcher
from reconmatrix.application.services.target_hints import unknown_suffix_hint
from reconmatrix.cli.app import app
from reconmatrix.core.domain.target import Target, normalize_exclusion, normalize_target
from reconmatrix.core.domain.url import URL
from reconmatrix.core.exceptions import ScopeError
from reconmatrix.infrastructure.persistence.db import create_session_factory
from reconmatrix.infrastructure.persistence.repositories.bundle import RepositoryBundle


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("example.com", "example.com"),
        ("*.Example.COM.", "example.com"),
        ("https://www.example.com:8443/path?q=1", "www.example.com"),
        ("münchen.de", "xn--mnchen-3ya.de"),
    ],
)
def test_normalize_target_accepts_and_canonicalizes(raw: str, expected: str) -> None:
    assert normalize_target(raw) == expected


@pytest.mark.parametrize(
    "raw", ["", "1", "8.8.8.8", "10.0.0.0/8", "localhost", "exa mple.com", "-a.com",
            "a..com", "example.123", "http://"],
)
def test_normalize_target_rejects_malformed(raw: str) -> None:
    with pytest.raises(ScopeError):
        normalize_target(raw)


def test_target_from_string_validates_exclusions() -> None:
    target = Target.from_string("*.example.com", ["*.Internal.example.com"])
    assert target.scope.excluded_patterns == ["*.internal.example.com"]
    with pytest.raises(ScopeError):
        normalize_exclusion("bad pattern!")


def test_unknown_suffix_hint_suggests_fix_offline() -> None:
    assert unknown_suffix_hint("instore.co.in") is None
    assert unknown_suffix_hint("instore.co.in1") == (
        "'in1' is not a known public suffix — did you mean instore.co.in?"
    )
    # lab/internal names are warned about, never rejected
    assert unknown_suffix_hint("corp.local") == "'local' is not a known public suffix"


def test_scan_cli_rejects_malformed_target_without_traceback(tmp_path: Path) -> None:
    # A genuinely malformed entry (not a domain, not an IP/CIDR) is a clean CLI error, with
    # no scan started and nothing written.
    result = CliRunner().invoke(
        app, ["scan", "not a domain", "--yes", "--workspace-dir", str(tmp_path)]
    )
    assert result.exit_code == 2
    flat = " ".join(result.output.replace("│", " ").split())  # undo Rich box wrapping
    assert "no valid targets" in flat
    assert result.exception is None or isinstance(result.exception, SystemExit)
    assert not any(tmp_path.iterdir())  # nothing was created


def parse_url(raw: str, source: str) -> URL:
    return URL.from_raw(raw, normalize_url(raw), source)


def _repos(tmp_path: Path, excluded: list[str] | None = None) -> RepositoryBundle:
    session = create_session_factory(tmp_path / "t.db")()
    bundle = RepositoryBundle.create(session, scan_id="s")
    target = Target.from_string("*.example.com", excluded)
    bundle.scan.create("s", target)
    bundle.urls.set_scope_filter(ScopeMatcher(target.scope).is_in_scope)
    return bundle


def test_url_repository_refuses_out_of_scope_and_excluded_hosts(tmp_path: Path) -> None:
    repos = _repos(tmp_path, ["*.internal.example.com"])
    urls = [
        "https://example.com/login",
        "https://api.example.com/v1/users?id=1",
        "https://cdn.thirdparty.net/lib.js",  # third-party: referenced, not authorized
        "https://example.com.evil.net/x",  # suffix trick
        "https://db.internal.example.com/admin",  # excluded
        "https://8.8.8.8/",  # bare IP is not the domain scope
    ]
    stored = [repos.urls.upsert(parse_url(u, "gau")) for u in urls]
    assert [s is not None for s in stored] == [True, True, False, False, False, False]
    assert {u.host for u in repos.urls.list_all()} == {"example.com", "api.example.com"}
    assert repos.urls.rejected_hosts["cdn.thirdparty.net"] == 1


def test_url_repository_without_filter_keeps_legacy_behaviour(tmp_path: Path) -> None:
    session = create_session_factory(tmp_path / "t.db")()
    repos = RepositoryBundle.create(session, scan_id="s")
    repos.scan.create("s", Target.from_string("*.example.com"))
    assert repos.urls.upsert(parse_url("https://other.net/", "gau")) is not None
