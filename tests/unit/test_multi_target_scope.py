"""Multiple domains, scope files, IPv4/IPv6/CIDR validation, IP-scope seeding, and
failure isolation between targets."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from reconmatrix.application.plugins.base import ScanContext
from reconmatrix.application.plugins.process_runner import ProcessRunner
from reconmatrix.application.services.scope_matcher import ScopeMatcher
from reconmatrix.application.services.scope_parsing import parse_entries, parse_scope_file
from reconmatrix.application.use_cases.run_scans import (
    ParsedScope,
    UnitResult,
    plan_units,
    write_index,
)
from reconmatrix.core.domain.target import (
    Target,
    classify_scope_entry,
    normalize_ip_scope,
)
from reconmatrix.core.enums import ScanStatus
from reconmatrix.core.events import EventBus
from reconmatrix.core.exceptions import ScopeError
from reconmatrix.infrastructure.config.settings import Settings
from reconmatrix.infrastructure.persistence.db import create_session_factory
from reconmatrix.infrastructure.persistence.repositories.bundle import RepositoryBundle
from reconmatrix.infrastructure.workspace.workspace import Workspace
from reconmatrix.plugins.scope.ip_seed import IpScopeSeedPlugin


# --- entry classification + validation ---------------------------------------------------
@pytest.mark.parametrize(
    ("raw", "kind", "value"),
    [
        ("example.com", "domain", "example.com"),
        ("*.Example.com", "domain", "example.com"),
        # URLs normalize to their hostname only — scope is the host, never the path/port.
        ("https://drmcet.ac.in/", "domain", "drmcet.ac.in"),
        ("http://drmcet.ac.in:8080/login?next=/admin", "domain", "drmcet.ac.in"),
        ("drmcet.ac.in:443", "domain", "drmcet.ac.in"),
        ("1.2.3.4", "ip", "1.2.3.4/32"),
        ("10.0.0.0/24", "ip", "10.0.0.0/24"),
        ("10.0.0.5/24", "ip", "10.0.0.0/24"),  # non-strict host bits
        ("2001:db8::1", "ip", "2001:db8::1/128"),
        ("2001:db8::/32", "ip", "2001:db8::/32"),
        ("[2001:db8::1]", "ip", "2001:db8::1/128"),
        ("https://1.2.3.4:8443/x", "ip", "1.2.3.4/32"),
        ("https://[2001:db8::1]/a", "ip", "2001:db8::1/128"),
    ],
)
def test_classify_scope_entry(raw: str, kind: str, value: str) -> None:
    assert classify_scope_entry(raw) == (kind, value)


@pytest.mark.parametrize("raw", ["255", "123.456", "not a domain", "", "example.123", "http://"])
def test_classify_rejects_malformed(raw: str) -> None:
    with pytest.raises(ScopeError):
        classify_scope_entry(raw)


@pytest.mark.parametrize("raw", ["", "999.1.1.1", "10.0.0.0/40", "2001:db8::/200", "nope"])
def test_invalid_ip_scope_rejected(raw: str) -> None:
    with pytest.raises(ScopeError):
        normalize_ip_scope(raw)


def test_parse_entries_collects_errors_without_discarding_valid() -> None:
    parsed = parse_entries(["example.com, 10.0.0.0/24", "bad entry", "1.2.3.4", "example.com"])
    assert parsed.domains == ["example.com"]
    assert parsed.ip_ranges == ["10.0.0.0/24", "1.2.3.4/32"]
    assert [raw for raw, _ in parsed.errors] == ["bad", "entry"]


def test_parse_scope_file(tmp_path: Path) -> None:
    f = tmp_path / "scope.txt"
    f.write_text("# header\nexample.com\n\n10.0.0.0/30  # a range\nnot_valid!\nfoo.org\n")
    parsed = parse_scope_file(f)
    assert parsed.domains == ["example.com", "foo.org"]
    assert parsed.ip_ranges == ["10.0.0.0/30"]
    assert parsed.errors and parsed.errors[0][0] == "not_valid!"

    empty = tmp_path / "empty.txt"
    empty.write_text("# only comments\n")
    with pytest.raises(ScopeError):
        parse_scope_file(empty)


def test_scope_file_accepts_all_entry_kinds_and_is_one_error_per_line(tmp_path: Path) -> None:
    # Reproduces the real-world report: a scope file with a URL line
    # (``https://drmcet.ac.in/``) must be accepted, normalized to its host, and must dedupe
    # with the bare-domain form. Domains, URLs, host:port, IPv4, IPv6, CIDR, comments, and
    # blank lines are all supported; a malformed line is exactly one error.
    f = tmp_path / "targets.txt"
    f.write_text(
        "# client scope\n"
        "https://drmcet.ac.in/\n"
        "drmcet.ac.in\n"  # dupe of the URL's host → collapsed
        "http://sub.drmcet.ac.in:8080/login\n"
        "\n"
        "   \n"
        "10.0.0.0/30\n"
        "192.168.1.5\n"
        "2001:db8::/48  # ipv6 range\n"
        "this is not valid!!\n"
    )
    parsed = parse_scope_file(f)
    assert parsed.domains == ["drmcet.ac.in", "sub.drmcet.ac.in"]
    assert parsed.ip_ranges == ["10.0.0.0/30", "192.168.1.5/32", "2001:db8::/48"]
    # the single malformed line is one error, not several word-split tokens
    assert parsed.errors == [("this is not valid!!", parsed.errors[0][1])]
    assert "not a valid domain" in parsed.errors[0][1]


def test_scope_file_url_preserves_scope_boundary(tmp_path: Path) -> None:
    # A URL with a path/port must never widen scope to the path — only the host is authorized.
    f = tmp_path / "s.txt"
    f.write_text("https://drmcet.ac.in:8443/secret/admin?x=1\n")
    target = Target.from_entries(parse_scope_file(f).values)
    matcher = ScopeMatcher(target.scope)
    assert matcher.is_in_scope("drmcet.ac.in")
    assert matcher.is_in_scope("sub.drmcet.ac.in")  # subdomains of the host
    assert not matcher.is_in_scope("evil.com")


# --- scope matching for IPs --------------------------------------------------------------
def test_ip_scope_matching_and_exclusions() -> None:
    target = Target.from_entries(["10.0.0.0/24", "example.com"], ["10.0.0.5", "*.dev.example.com"])
    matcher = ScopeMatcher(target.scope)
    assert matcher.is_in_scope("10.0.0.9")
    assert not matcher.is_in_scope("10.0.0.5")  # excluded host IP
    assert not matcher.is_in_scope("10.0.1.1")  # outside the /24
    assert matcher.is_in_scope("api.example.com")
    assert not matcher.is_in_scope("x.dev.example.com")  # excluded subdomain
    # a resolved third-party IP is never authorized just by being resolved
    assert not matcher.is_in_scope("8.8.8.8")


# --- planning multiple units -------------------------------------------------------------
def test_plan_units_one_per_domain_plus_one_ip_unit() -> None:
    parsed = parse_entries(["a.com", "b.com", "10.0.0.0/24", "1.2.3.4"])
    units = plan_units(parsed)
    assert [u.label for u in units[:2]] == ["a.com", "b.com"]
    assert units[0].target.scope.root_domains == ["a.com"]
    ip_unit = units[2]
    assert ip_unit.target.scope.root_domains == []
    assert ip_unit.target.scope.ip_ranges == ["10.0.0.0/24", "1.2.3.4/32"]
    assert len(units) == 3


def test_single_domain_plans_exactly_one_unit() -> None:
    assert len(plan_units(parse_entries(["example.com"]))) == 1


# --- IP seed plugin ----------------------------------------------------------------------
def _ctx(tmp_path: Path, target: Target, settings: Settings | None = None) -> ScanContext:
    workspace = Workspace.create(tmp_path / "ws", target.raw_input, "scan-1")
    repos = RepositoryBundle.create(create_session_factory(workspace.db_path)(), "scan-1")
    repos.scan.create("scan-1", target)
    repos.commit()
    return ScanContext(
        scan_id="scan-1", target=target, workspace=workspace,
        config=settings or Settings(), repos=repos,
        process_runner=ProcessRunner(), event_bus=EventBus(),
    )


def test_ip_seed_expands_small_range_excludes_bad_hosts(tmp_path: Path) -> None:
    target = Target.from_entries(["10.0.0.0/29"], ["10.0.0.3"])
    ctx = _ctx(tmp_path, target)
    plugin = IpScopeSeedPlugin()
    raw = asyncio.run(plugin.run(plugin.prepare(ctx), ctx))  # type: ignore[arg-type]
    seeded = {ip.address for ip in plugin.parse(raw)}
    # /29 host addresses are .1-.6; .3 is excluded
    assert seeded == {"10.0.0.1", "10.0.0.2", "10.0.0.4", "10.0.0.5", "10.0.0.6"}
    plugin.report(plugin.parse(raw), ctx)
    assert {ip.address for ip in ctx.repos.ips.list_all()} == seeded


def test_ip_seed_does_not_expand_oversize_range(tmp_path: Path) -> None:
    target = Target.from_entries(["10.0.0.0/8"])
    ctx = _ctx(tmp_path, target)
    plugin = IpScopeSeedPlugin()
    raw = asyncio.run(plugin.run(plugin.prepare(ctx), ctx))  # type: ignore[arg-type]
    assert list(plugin.parse(raw)) == []  # not pre-expanded
    assert raw.note is not None and "max_ip_expansion" in raw.note


def test_ip_seed_noop_without_ip_scope(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, Target.from_string("example.com"))
    assert IpScopeSeedPlugin().prepare(ctx) is None


# --- failure isolation -------------------------------------------------------------------
def test_write_index_records_each_unit(tmp_path: Path) -> None:
    settings = Settings(workspace_base_dir=tmp_path)
    parsed = ParsedScope()
    parsed = parse_entries(["a.com", "b.com"])
    results = [
        UnitResult("a.com", "id1", ScanStatus.COMPLETED),
        UnitResult("b.com", None, ScanStatus.FAILED, "boom"),
    ]
    write_index(settings, parsed, results)
    index = json.loads((tmp_path / "scan_index.json").read_text())
    assert index["domains"] == ["a.com", "b.com"]
    statuses = {s["label"]: s["status"] for s in index["scans"]}
    assert statuses == {"a.com": "completed", "b.com": "failed"}
    assert index["scans"][1]["error"] == "boom"
