"""Each plugin's parse() against real captured tool output (see tests/fixtures/) —
these are the exact shapes subfinder/assetfinder/crt.sh/dnsx/httpx produced in a real
run, not hand-guessed schemas.
"""

from __future__ import annotations

from pathlib import Path

from reconmatrix.application.plugins.result import RawOutput
from reconmatrix.plugins.dns.dnsx import DnsxPlugin
from reconmatrix.plugins.http.httpx_probe import HttpxPlugin
from reconmatrix.plugins.subdomain.assetfinder import AssetfinderPlugin
from reconmatrix.plugins.subdomain.crtsh import CrtShPlugin
from reconmatrix.plugins.subdomain.subfinder import SubfinderPlugin

FIXTURES = Path(__file__).parent.parent / "fixtures"


def _raw(plugin_name: str, fixture_name: str) -> RawOutput:
    return RawOutput(
        plugin_name=plugin_name,
        log_path=FIXTURES / fixture_name,
        exit_code=0,
        duration_seconds=0.1,
        line_count=1,
    )


def test_subfinder_parse_lowercases_and_dedups_format() -> None:
    names = {s.name for s in SubfinderPlugin().parse(_raw("subfinder", "subfinder_output.txt"))}
    assert names == {"www.example.com", "dev.example.com", "example.com"}


def test_assetfinder_parse_filters_garbage_lines() -> None:
    raw = _raw("assetfinder", "assetfinder_output.txt")
    names = {s.name for s in AssetfinderPlugin().parse(raw)}
    # "subjectname@example.com" is not a valid hostname and must be dropped here;
    # "m.testexample.com" IS a valid hostname format-wise — scope filtering (a
    # separate concern, tested in test_scope_matcher.py) drops it later in report().
    assert names == {"example.com", "www.example.com", "m.testexample.com", "support.example.com"}


def test_crtsh_parse_splits_multi_value_san_and_strips_wildcard() -> None:
    names = {s.name for s in CrtShPlugin().parse(_raw("crtsh", "crtsh_output.json"))}
    assert names == {"www.example.com", "example.com"}


def test_dnsx_parse_yields_host_and_resolved_ips() -> None:
    results = dict(DnsxPlugin().parse(_raw("dnsx", "dnsx_output.jsonl")))
    assert results["example.com"] == ["104.20.23.154", "172.66.147.243"]
    assert results["www.example.com"] == ["104.20.23.154", "172.66.147.243"]


def test_httpx_parse_extracts_host_fields() -> None:
    hosts = list(HttpxPlugin().parse(_raw("httpx", "httpx_output.jsonl")))
    assert len(hosts) == 2
    example = next(h for h in hosts if h.url == "https://example.com")
    assert example.status_code == 200
    assert example.title == "Example Domain"
    assert example.ip_address == "104.20.23.154"
    assert example.headers["server"] == "cloudflare"
    assert example.is_live is True
