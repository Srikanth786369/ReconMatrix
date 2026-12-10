"""httpx live-host probe: input construction (always probes the authorized apex, even with
no enumerated subdomains — the reported "zero items" cause), and parse() against success,
empty, tool-error, and malformed output."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from reconmatrix.application.plugins.result import RawOutput
from reconmatrix.core.domain.subdomain import Subdomain
from reconmatrix.core.domain.target import Target
from reconmatrix.plugins.http.httpx_probe import HttpxPlugin


def _ctx(domain: str, subdomains: list[str]):  # type: ignore[no-untyped-def]
    repos = SimpleNamespace(
        subdomains=SimpleNamespace(
            list_all=lambda: [Subdomain(name=s, source_plugins={"x"}) for s in subdomains]
        )
    )
    return SimpleNamespace(target=Target.from_string(domain), repos=repos)


def _stdin_hosts(command) -> list[str]:  # type: ignore[no-untyped-def]
    return [h for h in command.stdin_data.splitlines() if h]


def test_prepare_always_probes_apex_and_www_with_no_subdomains() -> None:
    # The reported failure: passive enum found nothing, so httpx was skipped / probed nothing.
    command = HttpxPlugin().prepare(_ctx("drmcet.ac.in", []))
    assert command is not None
    assert _stdin_hosts(command) == ["drmcet.ac.in", "www.drmcet.ac.in"]


def test_prepare_merges_apex_with_discovered_subdomains_deduped() -> None:
    command = HttpxPlugin().prepare(
        _ctx("drmcet.ac.in", ["www.drmcet.ac.in", "portal.drmcet.ac.in"])
    )
    hosts = _stdin_hosts(command)
    assert hosts[:2] == ["drmcet.ac.in", "www.drmcet.ac.in"]
    assert "portal.drmcet.ac.in" in hosts
    assert hosts.count("www.drmcet.ac.in") == 1  # deduped against the seeded www


def test_prepare_returns_none_for_ip_only_scope() -> None:
    target = Target.from_string("10.0.0.0/30")  # no root domains
    ctx = SimpleNamespace(
        target=target, repos=SimpleNamespace(subdomains=SimpleNamespace(list_all=lambda: []))
    )
    assert HttpxPlugin().prepare(ctx) is None


def _raw(tmp_path: Path, content: str, *, exit_code: int = 0) -> RawOutput:
    log = tmp_path / "httpx.log"
    log.write_text(content)
    return RawOutput(
        plugin_name="httpx", log_path=log, exit_code=exit_code, duration_seconds=0.1,
        line_count=content.count("\n"),
    )


def test_parse_success(tmp_path: Path) -> None:
    line = (
        '{"url":"https://drmcet.ac.in","input":"drmcet.ac.in","status_code":200,'
        '"title":"DRMCET","host":"drmcet.ac.in","scheme":"https","port":"443"}'
    )
    hosts = list(HttpxPlugin().parse(_raw(tmp_path, line + "\n")))
    assert len(hosts) == 1 and hosts[0].url == "https://drmcet.ac.in"
    assert hosts[0].status_code == 200


def test_parse_empty_output(tmp_path: Path) -> None:
    assert list(HttpxPlugin().parse(_raw(tmp_path, ""))) == []


def test_parse_tool_error_output_yields_nothing(tmp_path: Path) -> None:
    # httpx returned non-zero (e.g. bad flag): parse must not invent hosts.
    raw = _raw(tmp_path, "flag provided but not defined: -bogus\n", exit_code=1)
    assert list(HttpxPlugin().parse(raw)) == []


def test_parse_malformed_lines_are_skipped(tmp_path: Path) -> None:
    content = (
        "not json at all\n"
        "{partial json\n"
        '{"no_url_field":true}\n'
        '{"url":"https://ok.drmcet.ac.in","input":"ok.drmcet.ac.in","status_code":200,'
        '"host":"ok.drmcet.ac.in","scheme":"https","port":"443"}\n'
    )
    hosts = list(HttpxPlugin().parse(_raw(tmp_path, content)))
    assert [h.url for h in hosts] == ["https://ok.drmcet.ac.in"]
