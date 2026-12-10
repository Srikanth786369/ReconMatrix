"""Dedup/merge invariants for the stage 4-10 repositories (ports, services,
technologies, WAF, URLs, directories, JS endpoints, findings, screenshots, whois).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from reconmatrix.core.domain.finding import InterestingFinding
from reconmatrix.core.domain.host import Host, IPAddress
from reconmatrix.core.domain.javascript_endpoint import JavascriptEndpoint
from reconmatrix.core.domain.port import Port
from reconmatrix.core.domain.screenshot import Screenshot
from reconmatrix.core.domain.service import Service
from reconmatrix.core.domain.target import Target
from reconmatrix.core.domain.technology import Technology
from reconmatrix.core.domain.url import URL
from reconmatrix.core.domain.waf import WAFResult
from reconmatrix.core.domain.whois import WhoisRecord
from reconmatrix.core.enums import FindingType, URLCategory
from reconmatrix.infrastructure.persistence.db import create_session_factory
from reconmatrix.infrastructure.persistence.repositories.bundle import RepositoryBundle
from reconmatrix.infrastructure.persistence.repositories.directory_repo import DirectoryEntry


@pytest.fixture
def repos(tmp_path: Path) -> RepositoryBundle:
    session_factory = create_session_factory(tmp_path / "test.db")
    session = session_factory()
    bundle = RepositoryBundle.create(session, scan_id="scan-1")
    bundle.scan.create("scan-1", Target.from_string("example.com"))
    bundle.commit()
    return bundle


def test_duplicate_ports_do_not_duplicate_rows(repos: RepositoryBundle) -> None:
    ip_id = repos.ips.upsert(IPAddress(address="1.2.3.4"))
    repos.ports.upsert(Port(ip_address="1.2.3.4", port_number=443, source_plugin="naabu"), ip_id)
    repos.ports.upsert(Port(ip_address="1.2.3.4", port_number=443, source_plugin="naabu"), ip_id)
    repos.commit()

    assert len(repos.ports.list_all()) == 1
    assert repos.ports.list_open_ports_by_ip() == {"1.2.3.4": [443]}


def test_service_upsert_merges_by_source_plugin(repos: RepositoryBundle) -> None:
    ip_id = repos.ips.upsert(IPAddress(address="1.2.3.4"))
    port_id = repos.ports.upsert(
        Port(ip_address="1.2.3.4", port_number=443, source_plugin="naabu"), ip_id
    )
    repos.services.upsert(
        Service(ip_address="1.2.3.4", port_number=443, service_name="https", source_plugin="nmap"),
        port_id,
    )
    repos.services.upsert(
        Service(ip_address="1.2.3.4", port_number=443, product="nginx", source_plugin="nmap"),
        port_id,
    )
    repos.commit()

    services = repos.services.list_all()
    assert len(services) == 1
    assert services[0].service_name == "https"
    assert services[0].product == "nginx"


def test_technology_upsert_dedupes_by_host_name_and_source(repos: RepositoryBundle) -> None:
    host_id = repos.hosts.upsert(Host(url="https://example.com"))
    repos.technologies.upsert(
        Technology(host_url="https://example.com", name="nginx", source_plugin="whatweb"), host_id
    )
    repos.technologies.upsert(
        Technology(host_url="https://example.com", name="nginx", source_plugin="whatweb"), host_id
    )
    repos.commit()

    assert len(repos.technologies.list_all()) == 1


def test_waf_upsert_dedupes_by_host(repos: RepositoryBundle) -> None:
    host_id = repos.hosts.upsert(Host(url="https://example.com"))
    repos.waf.upsert(
        WAFResult(host_url="https://example.com", detected=False, source_plugin="wafw00f"), host_id
    )
    repos.waf.upsert(
        WAFResult(
            host_url="https://example.com",
            name="Cloudflare",
            detected=True,
            source_plugin="wafw00f",
        ),
        host_id,
    )
    repos.commit()

    results = repos.waf.list_all()
    assert len(results) == 1
    assert results[0].detected is True
    assert results[0].name == "Cloudflare"


def test_url_upsert_merges_sources_and_categories(repos: RepositoryBundle) -> None:
    url_a = URL.from_raw("https://example.com/admin", "https://example.com/admin", "gau")
    url_b = URL.from_raw("https://example.com/admin", "https://example.com/admin", "waybackurls")
    repos.urls.upsert(url_a)
    url_id = repos.urls.upsert(url_b)
    repos.urls.add_categories(url_id, {URLCategory.ADMIN})
    repos.commit()

    urls = repos.urls.list_all()
    assert len(urls) == 1
    assert urls[0].source_plugins == {"gau", "waybackurls"}
    assert urls[0].categories == {URLCategory.ADMIN}
    assert repos.urls.list_by_category(URLCategory.ADMIN) == urls


def test_directory_upsert_dedupes_by_url(repos: RepositoryBundle) -> None:
    repos.directories.upsert(
        DirectoryEntry(
            url="https://example.com/backup",
            status_code=200,
            content_length=1,
            source_plugin="feroxbuster",
        )
    )
    repos.directories.upsert(
        DirectoryEntry(
            url="https://example.com/backup",
            status_code=200,
            content_length=2,
            source_plugin="feroxbuster",
        )
    )
    repos.commit()

    assert len(repos.directories.list_all()) == 1


def test_javascript_endpoint_upsert_dedupes(repos: RepositoryBundle) -> None:
    endpoint = JavascriptEndpoint(
        source_url="https://example.com/app.js", endpoint="/api/v1/users", category="rest"
    )
    repos.js_endpoints.upsert(endpoint)
    repos.js_endpoints.upsert(endpoint)
    repos.commit()

    assert len(repos.js_endpoints.list_all()) == 1


def test_finding_add_dedupes_by_type_and_evidence(repos: RepositoryBundle) -> None:
    finding = InterestingFinding(
        finding_type=FindingType.GIT_EXPOSURE,
        url=None,
        evidence="https://example.com/.git/HEAD",
        source_plugin="interesting-detector",
    )
    repos.findings.add(finding)
    repos.findings.add(finding)
    repos.commit()

    assert len(repos.findings.list_all()) == 1


def test_screenshot_upsert_dedupes_by_host(repos: RepositoryBundle) -> None:
    host_id = repos.hosts.upsert(Host(url="https://example.com"))
    repos.screenshots.upsert(
        Screenshot(host_url="https://example.com", file_path="screenshots/a.png"), host_id
    )
    repos.screenshots.upsert(
        Screenshot(host_url="https://example.com", file_path="screenshots/b.png"), host_id
    )
    repos.commit()

    shots = repos.screenshots.list_all()
    assert len(shots) == 1
    assert shots[0].file_path == "screenshots/b.png"


def test_whois_upsert_dedupes_by_domain(repos: RepositoryBundle) -> None:
    repos.whois.upsert(WhoisRecord(domain="example.com", registrar="Registrar A"))
    repos.whois.upsert(WhoisRecord(domain="example.com", registrar="Registrar B"))
    repos.commit()

    records = repos.whois.list_all()
    assert len(records) == 1
    assert records[0].registrar == "Registrar B"
