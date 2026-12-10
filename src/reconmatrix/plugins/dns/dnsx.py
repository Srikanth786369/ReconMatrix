"""dnsx — resolves every discovered subdomain to its A records.

Reads its input from the subdomain repository (not from the subfinder/assetfinder/crtsh
plugins directly) and feeds it to the tool over stdin — this is the pattern every
"depends on a previous stage's data" plugin follows.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator

from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.core.domain.dns_record import DNSRecord
from reconmatrix.core.domain.host import IPAddress
from reconmatrix.core.enums import DNSRecordType, PipelineStage

# host, resolved A records
DnsxResult = tuple[str, list[str]]


class DnsxPlugin(Plugin[DnsxResult]):
    name = "dnsx"
    stage = PipelineStage.DNS_RESOLUTION
    requires_binary = "dnsx"
    timeout_seconds = 180
    max_retries = 1

    def prepare(self, ctx: ScanContext) -> Command | None:
        subdomains = ctx.repos.subdomains.list_all()
        if not subdomains:
            return None
        stdin_data = "\n".join(s.name for s in subdomains) + "\n"
        return Command(
            plugin_name=self.name,
            argv=["dnsx", "-silent", "-a", "-json"],
            stdin_data=stdin_data,
        )

    def parse(self, raw: RawOutput) -> Iterator[DnsxResult]:
        if not raw.succeeded:
            return
        with raw.log_path.open() as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                except json.JSONDecodeError:
                    continue
                host = str(data.get("host", "")).strip().lower()
                ips = data.get("a") or []
                if host and ips:
                    yield host, ips

    def report(self, parsed: Iterable[DnsxResult], ctx: ScanContext) -> int:
        count = 0
        for host, ips in parsed:
            subdomain_id = ctx.repos.subdomains.get_id_by_name(host)
            if subdomain_id is None:
                continue
            for ip_str in ips:
                try:
                    ip = IPAddress(address=ip_str)
                except ValueError:
                    continue
                ip_id = ctx.repos.ips.upsert(ip)
                ctx.repos.ips.link_subdomain(subdomain_id, ip_id)
                ctx.repos.dns.upsert(
                    DNSRecord(
                        subdomain_name=host,
                        record_type=DNSRecordType.A,
                        value=ip.address,
                    ),
                    subdomain_id,
                )
                count += 1
        return count
