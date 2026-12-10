"""RDAP fallback: JSON->whois-text conversion, RIR endpoint iteration, and that the
whois/ip-enrichment plugins actually fall back to RDAP when the whois binary is absent.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

import reconmatrix.infrastructure.external_apis.rdap as rdap
import reconmatrix.plugins.whois.ip_enrichment as ip_mod
import reconmatrix.plugins.whois.whois_plugin as whois_mod
from reconmatrix.application.plugins.result import Command
from reconmatrix.plugins.whois.ip_enrichment import IpEnrichmentPlugin
from reconmatrix.plugins.whois.whois_plugin import WhoisPlugin

_DOMAIN_RDAP = {
    "ldhName": "EXAMPLE.COM",
    "events": [
        {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
        {"eventAction": "expiration", "eventDate": "2025-08-13T04:00:00Z"},
    ],
    "entities": [
        {
            "roles": ["registrar"],
            "vcardArray": ["vcard", [["version", {}, "text", "4.0"],
                                     ["fn", {}, "text", "Example Registrar LLC"]]],
        }
    ],
    "nameservers": [{"ldhName": "NS1.EXAMPLE.COM"}, {"ldhName": "NS2.EXAMPLE.COM"}],
}

_IP_RDAP = {
    "name": "GOOGLE",
    "entities": [
        {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Google LLC"]]]}
    ],
}


def test_domain_rdap_renders_whois_style_fields() -> None:
    text = rdap.domain_rdap_to_whois_text(_DOMAIN_RDAP)
    assert "Registrar: Example Registrar LLC" in text
    assert "Creation Date: 1995-08-14T04:00:00Z" in text
    assert "Registry Expiry Date: 2025-08-13T04:00:00Z" in text
    assert "Name Server: NS1.EXAMPLE.COM" in text
    assert "Name Server: NS2.EXAMPLE.COM" in text


def test_ip_rdap_renders_netname_and_org() -> None:
    text = rdap.ip_rdap_to_whois_text(_IP_RDAP)
    assert "NetName: GOOGLE" in text
    assert "OrgName: Google LLC" in text


def test_empty_rdap_object_renders_nothing() -> None:
    assert rdap.domain_rdap_to_whois_text({}) == ""
    assert rdap.ip_rdap_to_whois_text({}) == ""


def test_fetch_ip_rdap_iterates_rirs_until_one_answers(monkeypatch) -> None:
    calls: list[str] = []

    def fake_get_json(url: str, timeout: float):
        calls.append(url)
        return _IP_RDAP if "apnic" in url else None  # only APNIC has the record

    monkeypatch.setattr(rdap, "_get_json", fake_get_json)
    text = rdap.fetch_ip_rdap_text("1.2.3.4", 5.0)

    assert text is not None and "NetName: GOOGLE" in text
    # bootstrap + ARIN + RIPE were tried before APNIC answered.
    assert len(calls) == 4
    assert any("apnic" in c for c in calls)


def test_fetch_ip_rdap_returns_none_when_all_rirs_fail(monkeypatch) -> None:
    monkeypatch.setattr(rdap, "_get_json", lambda url, timeout: None)
    assert rdap.fetch_ip_rdap_text("1.2.3.4", 5.0) is None


@pytest.mark.asyncio
async def test_whois_plugin_falls_back_to_rdap_without_binary(tmp_path: Path, monkeypatch) -> None:
    # No whois binary on PATH -> plugin must use RDAP, not be skipped.
    monkeypatch.setattr(whois_mod.shutil, "which", lambda _name: None)
    monkeypatch.setattr(
        whois_mod,
        "fetch_domain_rdap_text",
        lambda domain, timeout: rdap.domain_rdap_to_whois_text(_DOMAIN_RDAP),
    )
    ctx = SimpleNamespace(
        workspace=SimpleNamespace(raw_log_path=lambda name: tmp_path / f"{name}.log")
    )
    plugin = WhoisPlugin()
    raw = await plugin.run(Command("whois", argv=["whois", "example.com"]), ctx)

    assert raw.succeeded
    records = list(plugin.parse(raw))
    assert len(records) == 1
    assert records[0].registrar == "Example Registrar LLC"
    assert records[0].name_servers == ["ns1.example.com", "ns2.example.com"]


@pytest.mark.asyncio
async def test_ip_enrichment_falls_back_to_rdap_without_binary(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(ip_mod.shutil, "which", lambda _name: None)
    monkeypatch.setattr(
        ip_mod, "fetch_ip_rdap_text", lambda ip, timeout: rdap.ip_rdap_to_whois_text(_IP_RDAP)
    )
    ip = SimpleNamespace(address="8.8.8.8")
    ctx = SimpleNamespace(
        repos=SimpleNamespace(ips=SimpleNamespace(list_all=lambda: [ip])),
        workspace=SimpleNamespace(raw_log_path=lambda name: tmp_path / f"{name}.log"),
        process_runner=None,
    )
    plugin = IpEnrichmentPlugin()
    raw = await plugin.run(Command("ip-enrichment", argv=["whois"]), ctx)

    assert raw.succeeded
    results = list(plugin.parse(raw))
    assert len(results) == 1
    address, org, netname, _asn = results[0]
    assert address == "8.8.8.8"
    assert org == "Google LLC"
    assert netname == "GOOGLE"
