"""IP whois enrichment — the only paid-API-free way to get ASN org / hosting-provider /
cloud / CDN hints for every resolved IP, reusing the same ``whois`` binary the domain
whois plugin needs (RFC 3912 whois servers answer both domain and IP queries).

Capped at a bounded number of concurrent lookups so a large scope doesn't spawn an
unbounded number of subprocesses in one plugin.
"""

from __future__ import annotations

import asyncio
import re
import shutil
from collections.abc import Iterable, Iterator

from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.application.services.enrichment import classify_provider
from reconmatrix.core.domain.host import IPAddress
from reconmatrix.core.enums import PipelineStage
from reconmatrix.infrastructure.external_apis.rdap import fetch_ip_rdap_text

_ORG_PATTERNS = [
    re.compile(r"^OrgName:\s*(.+)$", re.I | re.M),
    re.compile(r"^org-name:\s*(.+)$", re.I | re.M),
    re.compile(r"^Organization:\s*(.+)$", re.I | re.M),
    re.compile(r"^descr:\s*(.+)$", re.I | re.M),
]
_NETNAME_PATTERN = re.compile(r"^(?:NetName|netname):\s*(.+)$", re.I | re.M)
_ASN_PATTERN = re.compile(r"^(?:OriginAS|origin):\s*AS?(\d+)$", re.I | re.M)

_MAX_CONCURRENT_LOOKUPS = 8
_MAX_IPS_PER_SCAN = 100

# ip address, org text, netname, asn
IpWhoisResult = tuple[str, str | None, str | None, int | None]


class IpEnrichmentPlugin(Plugin[IpWhoisResult]):
    name = "ip-enrichment"
    stage = PipelineStage.IP_ENRICHMENT
    # No requires_binary: falls back to RDAP per IP when whois is absent/fails, so it must
    # run rather than be skipped.
    requires_binary = None
    optional_binaries = ("whois",)
    timeout_seconds = 20
    max_retries = 0

    def prepare(self, ctx: ScanContext) -> Command | None:
        ips = ctx.repos.ips.list_all()
        if not ips:
            return None
        return Command(plugin_name=self.name, argv=["whois"])  # real work happens in run()

    async def run(self, command: Command, ctx: ScanContext) -> RawOutput:
        addresses = [ip.address for ip in ctx.repos.ips.list_all()][:_MAX_IPS_PER_SCAN]
        combined_log = ctx.workspace.raw_log_path(self.name)
        combined_log.parent.mkdir(parents=True, exist_ok=True)

        whois_available = shutil.which("whois") is not None
        semaphore = asyncio.Semaphore(_MAX_CONCURRENT_LOOKUPS)

        async def _lookup(address: str) -> tuple[bool, str, str]:
            async with semaphore:
                # 1) whois binary if present and its server answers...
                if whois_available:
                    sub_log = ctx.workspace.raw_log_path(f"{self.name}-{address.replace(':', '_')}")
                    sub_command = Command(plugin_name=self.name, argv=["whois", address])
                    result = await ctx.process_runner.run(
                        sub_command, sub_log, self.timeout_seconds, self.max_retries
                    )
                    if result.succeeded:
                        return True, address, sub_log.read_text(errors="replace")
                # 2) ...otherwise RDAP (IANA bootstrap + the five RIRs).
                rdap_text = await asyncio.to_thread(
                    fetch_ip_rdap_text, address, float(self.timeout_seconds)
                )
                if rdap_text:
                    return True, address, rdap_text
                return False, address, ""

        outcomes = await asyncio.gather(*(_lookup(address) for address in addresses))

        line_count = 0
        with combined_log.open("w") as out:
            for _, address, text in outcomes:
                if not text:
                    continue
                out.write(f"### {address}\n{text}\n")
                line_count += 1

        # Succeeds if at least one IP was enriched (via whois OR RDAP); FAILED only if every
        # IP failed both sources, so a total outage isn't checkpointed as SUCCESS.
        any_success = any(ok for ok, _, _ in outcomes)
        exit_code = 0 if (not outcomes or any_success) else 1
        return RawOutput(
            plugin_name=self.name,
            log_path=combined_log,
            exit_code=exit_code,
            duration_seconds=0.0,
            line_count=line_count,
        )

    def parse(self, raw: RawOutput) -> Iterator[IpWhoisResult]:
        if not raw.log_path.exists():
            return
        text = raw.log_path.read_text(errors="replace")
        for block in text.split("### ")[1:]:
            address, _, body = block.partition("\n")
            address = address.strip()
            if not address:
                continue
            org = next(
                (m.group(1).strip() for pattern in _ORG_PATTERNS if (m := pattern.search(body))),
                None,
            )
            netname_match = _NETNAME_PATTERN.search(body)
            asn_match = _ASN_PATTERN.search(body)
            yield (
                address,
                org,
                netname_match.group(1).strip() if netname_match else None,
                int(asn_match.group(1)) if asn_match else None,
            )

    def report(self, parsed: Iterable[IpWhoisResult], ctx: ScanContext) -> int:
        count = 0
        for address, org, netname, asn in parsed:
            cloud_provider, is_cdn = classify_provider(org or netname)
            ctx.repos.ips.upsert(
                IPAddress(
                    address=address,
                    asn=asn,
                    asn_org=org,
                    hosting_provider=netname or org,
                    cloud_provider=cloud_provider,
                    is_cdn=is_cdn,
                )
            )
            count += 1
        return count
