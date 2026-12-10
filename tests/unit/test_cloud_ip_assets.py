"""Reverse-DNS + CDN/origin cloud-IP classification: PTR classifier, region extraction,
plugin parse/report, IP reverse_dns persistence, and the provider-inventory drill-down.
All offline — reverse-DNS lookups go through asyncio.to_thread in the plugin and are not
exercised here.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from reconmatrix.application.pipeline.stage import STAGE_DEPENDENCIES, validate_dag
from reconmatrix.application.plugins.result import RawOutput
from reconmatrix.application.services.enrichment import (
    classify_reverse_dns,
    region_from_reverse_dns,
)
from reconmatrix.core.domain.host import IPAddress
from reconmatrix.core.domain.target import Target
from reconmatrix.core.enums import CloudProvider, PipelineStage
from reconmatrix.infrastructure.persistence.db import create_session_factory
from reconmatrix.infrastructure.persistence.repositories.bundle import RepositoryBundle
from reconmatrix.plugins.cloud.ip_assets import CloudIpAssetPlugin, IpAssetResult
from reconmatrix.reporting import aggregations as agg


def test_classify_reverse_dns_cdn_and_origin() -> None:
    assert classify_reverse_dns("server-1-2-3-4.cloudfront.net") == (CloudProvider.AWS, True)
    assert classify_reverse_dns("a1.deploy.akamaitechnologies.com") == (CloudProvider.AKAMAI, True)
    assert classify_reverse_dns("cache.fastly.net") == (CloudProvider.FASTLY, True)
    assert classify_reverse_dns("x.cloudflare.com") == (CloudProvider.CLOUDFLARE, True)
    # origins (not CDN edges)
    assert classify_reverse_dns("ec2-52-1-2-3.us-west-2.compute.amazonaws.com") == (
        CloudProvider.AWS,
        False,
    )
    assert classify_reverse_dns("203-0-113-1.gae.googleusercontent.com") == (
        CloudProvider.GCP,
        False,
    )
    assert classify_reverse_dns("li1234-56.members.linode.com") == (CloudProvider.LINODE, False)
    assert classify_reverse_dns("static.clients.your-server.de") == (CloudProvider.HETZNER, False)
    # no signal
    assert classify_reverse_dns(None) == (None, False)
    assert classify_reverse_dns("mail.example.com") == (None, False)


def test_region_from_reverse_dns() -> None:
    assert region_from_reverse_dns("ec2-52-1-2-3.us-west-2.compute.amazonaws.com") == "us-west-2"
    assert region_from_reverse_dns("host.example.com") is None
    assert region_from_reverse_dns(None) is None


def test_plugin_parse_reads_jsonl(tmp_path: Path) -> None:
    log = tmp_path / "cloud-ip-assets.log"
    log.write_text(
        json.dumps(
            {
                "address": "52.1.2.3",
                "reverse_dns": "ec2-52-1-2-3.us-west-2.compute.amazonaws.com",
                "provider": "aws",
                "is_cdn": False,
                "owner": "Amazon",
                "region": "us-west-2",
            }
        )
        + "\n"
    )
    raw = RawOutput("cloud-ip-assets", log, exit_code=0, duration_seconds=0.1, line_count=1)
    results = list(CloudIpAssetPlugin().parse(raw))
    assert len(results) == 1
    assert results[0].address == "52.1.2.3"
    assert results[0].provider == "aws"
    assert results[0].region == "us-west-2"


def test_report_backfills_reverse_dns_and_writes_cloud_assets(tmp_path: Path) -> None:
    repos = RepositoryBundle.create(create_session_factory(tmp_path / "t.db")(), "s")
    repos.scan.create("s", Target.from_string("example.com"))
    # pre-existing enriched IP (as ip-enrichment would have left it)
    repos.ips.upsert(
        IPAddress(address="52.1.2.3", cloud_provider=CloudProvider.AWS, asn_org="Amazon")
    )
    repos.commit()

    ctx = SimpleNamespace(repos=repos)
    results = [
        IpAssetResult(
            address="52.1.2.3",
            reverse_dns="ec2-52-1-2-3.us-west-2.compute.amazonaws.com",
            provider="aws",
            is_cdn=False,
            owner="Amazon",
            region="us-west-2",
        ),
        IpAssetResult(
            address="151.101.1.1",
            reverse_dns="cache.fastly.net",
            provider="fastly",
            is_cdn=True,
            owner="Fastly",
            region=None,
        ),
    ]
    assert CloudIpAssetPlugin().report(results, ctx) == 2
    repos.commit()

    # reverse DNS backfilled onto the existing IP without clobbering its enrichment
    ip = next(i for i in repos.ips.list_all() if i.address == "52.1.2.3")
    assert ip.reverse_dns == "ec2-52-1-2-3.us-west-2.compute.amazonaws.com"
    assert ip.cloud_provider is CloudProvider.AWS  # preserved

    assets = {a.identifier: a for a in repos.cloud_assets.list_all()}
    assert assets["52.1.2.3"].asset_type == "origin_ip"
    assert assets["52.1.2.3"].region == "us-west-2"
    assert assets["52.1.2.3"].hostname == "ec2-52-1-2-3.us-west-2.compute.amazonaws.com"
    assert assets["151.101.1.1"].asset_type == "cdn_ip"


def test_provider_inventory_includes_origin_hosts_and_ptr_only_providers() -> None:
    ips = [{"address": "52.1.2.3", "cloud_provider": "aws", "is_cdn": False}]
    cloud_assets = [
        {
            "asset_type": "origin_ip",
            "provider": "aws",
            "identifier": "52.1.2.3",
            "hostname": "ec2-52-1-2-3.us-west-2.compute.amazonaws.com",
            "owner": "Amazon",
        },
        # a provider surfaced ONLY via a PTR-classified cloud_asset row (no ip_address row)
        {
            "asset_type": "cdn_ip",
            "provider": "fastly",
            "identifier": "151.101.1.1",
            "hostname": "cache.fastly.net",
            "owner": "Fastly",
        },
    ]
    report = agg.cloud_asset_report(ips, [], cloud_assets)
    aws = next(r for r in report["provider_inventory"] if r["provider"] == "aws")
    assert aws["origin_ips"] == 1
    assert aws["owner"] == "Amazon"
    assert aws["origin_hosts"] == ["ec2-52-1-2-3.us-west-2.compute.amazonaws.com"]
    # provider found only via PTR still appears, counted from the cloud_asset rows
    fastly = next(r for r in report["provider_inventory"] if r["provider"] == "fastly")
    assert fastly["cdn_ips"] == 1
    assert fastly["assets"] == 1


def test_cloud_ip_enrichment_stage_wired_into_dag() -> None:
    validate_dag()
    assert PipelineStage.IP_ENRICHMENT in STAGE_DEPENDENCIES[PipelineStage.CLOUD_IP_ENRICHMENT]
    assert PipelineStage.CLOUD_IP_ENRICHMENT in STAGE_DEPENDENCIES[PipelineStage.REPORT_GENERATION]
