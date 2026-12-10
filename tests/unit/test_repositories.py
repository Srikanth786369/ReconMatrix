"""Dedup/merge is a DB-enforced invariant, not caller discipline — these tests exercise
the actual SQLite unique constraints and upsert logic through the repository layer.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from reconmatrix.core.domain.dns_record import DNSRecord
from reconmatrix.core.domain.host import IPAddress
from reconmatrix.core.domain.subdomain import Subdomain
from reconmatrix.core.domain.target import Target
from reconmatrix.core.enums import DNSRecordType, PipelineStage, PluginStatus
from reconmatrix.infrastructure.persistence.db import create_session_factory
from reconmatrix.infrastructure.persistence.repositories.bundle import RepositoryBundle


@pytest.fixture
def repos(tmp_path: Path) -> RepositoryBundle:
    session_factory = create_session_factory(tmp_path / "test.db")
    session = session_factory()
    bundle = RepositoryBundle.create(session, scan_id="scan-1")
    bundle.scan.create("scan-1", Target.from_string("example.com"))
    bundle.commit()
    return bundle


def test_duplicate_subdomains_merge_source_plugins(repos: RepositoryBundle) -> None:
    repos.subdomains.upsert(Subdomain(name="www.example.com", source_plugins={"subfinder"}))
    repos.subdomains.upsert(Subdomain(name="WWW.example.com", source_plugins={"assetfinder"}))
    repos.commit()

    all_subdomains = repos.subdomains.list_all()
    assert len(all_subdomains) == 1
    assert all_subdomains[0].source_plugins == {"subfinder", "assetfinder"}


def test_duplicate_ips_merge_enrichment_without_clobbering(repos: RepositoryBundle) -> None:
    repos.ips.upsert(IPAddress(address="1.2.3.4", asn=64500))
    repos.ips.upsert(IPAddress(address="1.2.3.4", hosting_provider="Acme Hosting"))
    repos.commit()

    ips = repos.ips.list_all()
    assert len(ips) == 1
    assert ips[0].asn == 64500
    assert ips[0].hosting_provider == "Acme Hosting"


def test_duplicate_dns_records_do_not_duplicate_rows(repos: RepositoryBundle) -> None:
    subdomain = Subdomain(name="www.example.com", source_plugins={"dnsx"})
    subdomain_id = repos.subdomains.upsert(subdomain)
    record = DNSRecord(
        subdomain_name="www.example.com", record_type=DNSRecordType.A, value="1.2.3.4"
    )
    repos.dns.upsert(record, subdomain_id)
    repos.dns.upsert(record, subdomain_id)
    repos.commit()

    assert len(repos.dns.list_for_subdomain(subdomain_id)) == 1


def test_checkpoint_marks_and_reports_completion(repos: RepositoryBundle) -> None:
    assert not repos.checkpoints.is_done(PipelineStage.SUBDOMAIN_ENUM, "subfinder")
    repos.checkpoints.mark(PipelineStage.SUBDOMAIN_ENUM, "subfinder", PluginStatus.SUCCESS)
    repos.commit()
    assert repos.checkpoints.is_done(PipelineStage.SUBDOMAIN_ENUM, "subfinder")


def test_checkpoint_skipped_status_is_not_considered_done(repos: RepositoryBundle) -> None:
    repos.checkpoints.mark(PipelineStage.SUBDOMAIN_ENUM, "amass", PluginStatus.SKIPPED)
    repos.commit()
    assert not repos.checkpoints.is_done(PipelineStage.SUBDOMAIN_ENUM, "amass")
