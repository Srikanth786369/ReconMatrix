"""Reverse-DNS + CDN/origin cloud-IP classification (stage CLOUD_IP_ENRICHMENT).

For every resolved IP — already ASN/cloud-enriched by the ip-enrichment plugin — this
does a reverse-DNS (PTR) lookup and classifies the IP as a CDN edge vs. a likely origin,
then records it in the cloud-asset inventory (``cdn_ip`` / ``origin_ip``) and backfills
the IP's ``reverse_dns``. Recon-only: PTR lookups go through the resolver; the IP itself
is never connected to or probed.

No external binary: reverse DNS is done in-process with the stdlib resolver, bounded
concurrency, and a per-lookup timeout — the same in-thread pattern as ip-enrichment.
"""

from __future__ import annotations

import asyncio
import json
import socket
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.application.services.enrichment import (
    classify_reverse_dns,
    region_from_reverse_dns,
)
from reconmatrix.core.domain.cloud_asset import CloudAsset
from reconmatrix.core.domain.host import IPAddress
from reconmatrix.core.enums import CloudProvider, PipelineStage

_MAX_IPS = 200
_MAX_CONCURRENT_LOOKUPS = 16
_LOOKUP_TIMEOUT_SECONDS = 5


@dataclass(slots=True)
class IpAssetResult:
    address: str
    reverse_dns: str | None
    provider: str | None  # CloudProvider value, or None if not cloud-hosted
    is_cdn: bool
    owner: str | None
    region: str | None


def _reverse_lookup(address: str) -> str | None:
    try:
        host, _aliases, _addresses = socket.gethostbyaddr(address)
    except OSError:  # herror/gaierror/timeout all subclass OSError
        return None
    return host or None


class CloudIpAssetPlugin(Plugin[IpAssetResult]):
    name = "cloud-ip-assets"
    stage = PipelineStage.CLOUD_IP_ENRICHMENT
    requires_binary = None
    timeout_seconds = 30
    max_retries = 0

    def prepare(self, ctx: ScanContext) -> Command | None:
        if not ctx.repos.ips.list_all():
            return None
        return Command(plugin_name=self.name, argv=[])

    async def run(self, command: Command, ctx: ScanContext) -> RawOutput:
        ips = ctx.repos.ips.list_all()[:_MAX_IPS]
        combined_log = ctx.workspace.raw_log_path(self.name)
        combined_log.parent.mkdir(parents=True, exist_ok=True)
        semaphore = asyncio.Semaphore(_MAX_CONCURRENT_LOOKUPS)

        async def _lookup(ip: IPAddress) -> dict[str, object]:
            async with semaphore:
                try:
                    ptr = await asyncio.wait_for(
                        asyncio.to_thread(_reverse_lookup, ip.address),
                        timeout=_LOOKUP_TIMEOUT_SECONDS,
                    )
                except TimeoutError:
                    ptr = None
            provider_from_ptr, cdn_from_ptr = classify_reverse_dns(ptr)
            if ip.cloud_provider is not None:
                provider = ip.cloud_provider.value
            elif provider_from_ptr is not None:
                provider = provider_from_ptr.value
            else:
                provider = None
            return {
                "address": ip.address,
                "reverse_dns": ptr,
                "provider": provider,
                "is_cdn": bool(ip.is_cdn or cdn_from_ptr),
                "owner": ip.asn_org or ip.hosting_provider,
                "region": region_from_reverse_dns(ptr),
            }

        results = await asyncio.gather(*(_lookup(ip) for ip in ips))
        line_count = 0
        with combined_log.open("w") as out:
            for row in results:
                out.write(json.dumps(row) + "\n")
                line_count += 1

        # A "no PTR" answer is the common, successful case, and a resolver hiccup just
        # yields None — there's no outage signal worth failing on, so the run succeeds
        # whenever there were IPs to look at.
        return RawOutput(
            plugin_name=self.name,
            log_path=combined_log,
            exit_code=0,
            duration_seconds=0.0,
            line_count=line_count,
        )

    def parse(self, raw: RawOutput) -> Iterator[IpAssetResult]:
        if not raw.log_path.exists():
            return
        with raw.log_path.open() as handle:
            for line in handle:
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    data = json.loads(stripped)
                except json.JSONDecodeError:
                    continue
                address = data.get("address")
                if not address:
                    continue
                yield IpAssetResult(
                    address=address,
                    reverse_dns=data.get("reverse_dns"),
                    provider=data.get("provider"),
                    is_cdn=bool(data.get("is_cdn")),
                    owner=data.get("owner"),
                    region=data.get("region"),
                )

    def report(self, parsed: Iterable[IpAssetResult], ctx: ScanContext) -> int:
        count = 0
        for result in parsed:
            # Backfill the IP's reverse DNS (non-destructive upsert merge).
            if result.reverse_dns:
                ctx.repos.ips.upsert(
                    IPAddress(address=result.address, reverse_dns=result.reverse_dns)
                )
            # Cloud-hosted IPs also become typed cloud assets for the provider drill-down.
            if result.provider:
                try:
                    provider = CloudProvider(result.provider)
                except ValueError:
                    provider = CloudProvider.UNKNOWN
                ctx.repos.cloud_assets.upsert(
                    CloudAsset(
                        provider=provider,
                        asset_type="cdn_ip" if result.is_cdn else "origin_ip",
                        identifier=result.address,
                        hostname=result.reverse_dns,
                        owner=result.owner,
                        region=result.region,
                        discovery_method="reverse-dns" if result.reverse_dns else "asn",
                        source_plugin=self.name,
                    )
                )
                count += 1
            elif result.reverse_dns:
                count += 1
        return count
