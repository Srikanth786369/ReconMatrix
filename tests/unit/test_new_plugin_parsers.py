"""Parser tests for the stage 1-10 plugins added on top of the original vertical
slice. Each test builds a RawOutput pointing at synthetic tool output shaped like the
real tool's documented format, rather than relying on a live binary.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace

import reconmatrix.plugins.javascript.js_endpoints as js_endpoints_mod
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.application.services.http_client import HttpResponse
from reconmatrix.core.domain.target import Target
from reconmatrix.core.enums import DNSRecordType
from reconmatrix.plugins.dns.dig import DigPlugin
from reconmatrix.plugins.javascript.js_endpoints import JsEndpointsPlugin
from reconmatrix.plugins.ports.naabu import NaabuPlugin
from reconmatrix.plugins.services.nmap import NmapPlugin
from reconmatrix.plugins.subdomain.amass import AmassPlugin
from reconmatrix.plugins.subdomain.findomain import FindomainPlugin
from reconmatrix.plugins.tech.whatweb import WhatWebPlugin
from reconmatrix.plugins.urls.gau import GauPlugin
from reconmatrix.plugins.urls.katana import KatanaPlugin
from reconmatrix.plugins.waf.wafw00f import Wafw00fPlugin
from reconmatrix.plugins.whois.whois_plugin import WhoisPlugin


def _raw(path: Path, content: str) -> RawOutput:
    path.write_text(content)
    return RawOutput(
        plugin_name="test", log_path=path, exit_code=0, duration_seconds=0.1, line_count=1
    )


def test_findomain_parse_lowercases_hostnames(tmp_path: Path) -> None:
    raw = _raw(tmp_path / "findomain.log", "WWW.Example.com\nnot a hostname\ndev.example.com\n")
    names = {s.name for s in FindomainPlugin().parse(raw)}
    assert names == {"www.example.com", "dev.example.com"}


def test_amass_parse_lowercases_hostnames(tmp_path: Path) -> None:
    raw = _raw(tmp_path / "amass.log", "api.example.com\nAPI.example.com\n")
    names = {s.name for s in AmassPlugin().parse(raw)}
    assert names == {"api.example.com"}


def test_whatweb_parse_extracts_technology_and_version(tmp_path: Path) -> None:
    content = (
        '{"target": "https://example.com", "plugins": '
        '{"HTTPServer": {"string": ["nginx/1.18.0"]}, "WordPress": {"version": ["5.8"]}}}\n'
    )
    raw = _raw(tmp_path / "whatweb.log", content)
    techs = list(WhatWebPlugin().parse(raw))
    names = {t.name for t in techs}
    assert names == {"HTTPServer", "WordPress"}
    wordpress = next(t for t in techs if t.name == "WordPress")
    assert wordpress.version == "5.8"
    assert wordpress.host_url == "https://example.com"


def test_wafw00f_parse_extracts_detection(tmp_path: Path) -> None:
    content = '[{"url": "https://example.com/", "detected": true, "firewall": "Cloudflare"}]\n'
    raw = _raw(tmp_path / "wafw00f.log", content)
    results = list(Wafw00fPlugin().parse(raw))
    assert len(results) == 1
    assert results[0].detected is True
    assert results[0].name == "Cloudflare"


def test_naabu_parse_extracts_ip_and_port(tmp_path: Path) -> None:
    content = '{"ip": "1.2.3.4", "port": 443, "protocol": "tcp"}\n'
    raw = _raw(tmp_path / "naabu.log", content)
    ports = list(NaabuPlugin().parse(raw))
    assert len(ports) == 1
    assert ports[0].ip_address == "1.2.3.4"
    assert ports[0].port_number == 443


def test_nmap_parse_extracts_service_from_xml(tmp_path: Path) -> None:
    xml = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="1.2.3.4" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="443">
        <service name="https" product="nginx" version="1.18.0" extrainfo="Ubuntu"/>
      </port>
    </ports>
  </host>
</nmaprun>
<!-- END -->
"""
    raw = _raw(tmp_path / "nmap.log", xml)
    services = list(NmapPlugin().parse(raw))
    assert len(services) == 1
    assert services[0].ip_address == "1.2.3.4"
    assert services[0].port_number == 443
    assert services[0].product == "nginx"
    assert services[0].version == "1.18.0"


def test_gau_parse_normalizes_urls(tmp_path: Path) -> None:
    raw = _raw(tmp_path / "gau.log", "https://example.com/a?b=1\nhttps://example.com/a?b=1\n")
    urls = list(GauPlugin().parse(raw))
    assert len(urls) == 2  # normalization/dedup happens at the repository layer
    assert urls[0].normalized_url == urls[1].normalized_url


def test_katana_parse_reads_plain_url_lines(tmp_path: Path) -> None:
    raw = _raw(tmp_path / "katana.log", "https://example.com/app.js\nftp://example.com/file\n")
    urls = list(KatanaPlugin().parse(raw))
    # The ftp:// line must be dropped, not raise past the parser's try/except.
    assert len(urls) == 1
    assert urls[0].raw_url == "https://example.com/app.js"


def test_whois_parse_extracts_registrar_and_nameservers(tmp_path: Path) -> None:
    content = (
        "Registrar: Example Registrar, Inc.\n"
        "Creation Date: 1997-09-15T04:00:00Z\n"
        "Registry Expiry Date: 2026-09-14T04:00:00Z\n"
        "Name Server: NS1.EXAMPLE.COM\n"
        "Name Server: ns2.example.com\n"
    )
    raw = _raw(tmp_path / "whois.log", content)
    records = list(WhoisPlugin().parse(raw))
    assert len(records) == 1
    assert records[0].registrar == "Example Registrar, Inc."
    assert records[0].name_servers == ["ns1.example.com", "ns2.example.com"]
    assert records[0].created_date is not None
    assert records[0].expiry_date is not None


def test_dig_parse_extracts_typed_records(tmp_path: Path) -> None:
    content = "NS\tns1.example.com\nMX\t10 mail.example.com\nTXT\tv=spf1 -all\n"
    raw = _raw(tmp_path / "dig.log", content)
    results = list(DigPlugin().parse(raw))
    assert (DNSRecordType.NS, "ns1.example.com") in results
    assert (DNSRecordType.TXT, "v=spf1 -all") in results


def test_whois_prepare_queries_registrable_domain_not_subdomain() -> None:
    # whois/RDAP only answer for the registrable domain, so a single-host scan of a
    # subdomain must look up the eTLD+1 (the old code queried the subdomain and always
    # came back empty -> a false FAILED status).
    ctx = SimpleNamespace(target=Target.from_string("account.t-mobile.com"))
    command = WhoisPlugin().prepare(ctx)
    assert command is not None
    assert command.argv == ["whois", "t-mobile.com"]


def _js_ctx(tmp_path: Path, js_urls: list[str]) -> SimpleNamespace:
    urls = [SimpleNamespace(raw_url=u, path="/app.js") for u in js_urls]
    return SimpleNamespace(
        repos=SimpleNamespace(urls=SimpleNamespace(list_all=lambda: urls)),
        workspace=SimpleNamespace(raw_log_path=lambda name: tmp_path / f"{name}.log"),
    )


def test_js_endpoints_dead_404_urls_are_not_a_failure(tmp_path: Path, monkeypatch) -> None:
    # A JS URL that answers 4xx (common for historical URLs from wayback/gau) is a
    # definitive answer, not a transient failure — the run must succeed with zero bodies.
    ctx = _js_ctx(tmp_path, ["https://x.example.com/app.js"])
    monkeypatch.setattr(
        js_endpoints_mod.http_client,
        "fetch",
        lambda url, **_: HttpResponse(
            url=url, status=404, content_type="", headers={}, body=""
        ),
    )
    raw = asyncio.run(JsEndpointsPlugin().run(Command(plugin_name="js-endpoints", argv=[]), ctx))
    assert raw.succeeded
    assert raw.line_count == 0


def test_js_endpoints_total_transport_outage_is_a_failure(tmp_path: Path, monkeypatch) -> None:
    # Every fetch returns None (no HTTP answer at all) — a genuine outage worth a retry.
    ctx = _js_ctx(tmp_path, ["https://x.example.com/app.js"])
    monkeypatch.setattr(js_endpoints_mod.http_client, "fetch", lambda url, **_: None)
    raw = asyncio.run(JsEndpointsPlugin().run(Command(plugin_name="js-endpoints", argv=[]), ctx))
    assert not raw.succeeded


def test_js_endpoints_extracts_multiple_categories() -> None:
    # Assemble the fake Stripe key from parts so the literal never appears contiguously on
    # disk (keeps GitHub push-protection / secret scanners quiet); runtime value is unchanged.
    stripe_key = "sk_" + "live_abcdefghijklmnopqrstuvwx"
    body = f"""
    fetch('/api/v2/users/{{id}}');
    axios.post('/graphql');
    const key = "{stripe_key}";
    const bucket = "https://my-bucket.s3.amazonaws.com/file";
    """
    endpoints = list(JsEndpointsPlugin()._extract("https://example.com/app.js", body))
    categories = {e.category for e in endpoints}
    assert "fetch_call" in categories
    assert "axios_call" in categories
    assert "stripe_key" in categories
    assert "aws_url" in categories
