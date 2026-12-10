"""dig — NS/MX/TXT record intelligence for the root domain (WHOIS/DNS-intel stage).

A/AAAA resolution for every discovered subdomain is dnsx's job (dns_resolution stage);
this plugin is scoped to the handful of root-domain-level records a bug bounty hunter
reads first — nameservers, mail exchangers, SPF/DMARC/verification TXT records.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator

from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.core.domain.dns_record import DNSRecord
from reconmatrix.core.enums import DNSRecordType, PipelineStage

_RECORD_TYPES: tuple[DNSRecordType, ...] = (
    DNSRecordType.NS,
    DNSRecordType.MX,
    DNSRecordType.TXT,
)

# dig record -> DNSRecordType parse result
DigResult = tuple[DNSRecordType, str]


class DigPlugin(Plugin[DigResult]):
    name = "dig"
    stage = PipelineStage.WHOIS_DNS_INTEL
    requires_binary = "dig"
    timeout_seconds = 30
    max_retries = 1

    def prepare(self, ctx: ScanContext) -> Command | None:
        if not ctx.target.scope.root_domains:
            return None
        # A placeholder Command — the real per-record-type invocations happen in run().
        return Command(plugin_name=self.name, argv=["dig", ctx.target.scope.root_domains[0]])

    async def run(self, command: Command, ctx: ScanContext) -> RawOutput:
        domain = command.argv[-1]
        combined_log = ctx.workspace.raw_log_path(self.name)
        combined_log.parent.mkdir(parents=True, exist_ok=True)

        total_lines = 0
        results: list[RawOutput] = []
        with combined_log.open("w") as out:
            for record_type in _RECORD_TYPES:
                sub_log = ctx.workspace.raw_log_path(f"{self.name}-{record_type.value.lower()}")
                sub_command = Command(
                    plugin_name=self.name,
                    argv=["dig", "+short", record_type.value, domain],
                )
                result = await ctx.process_runner.run(
                    sub_command, sub_log, self.timeout_seconds, self.max_retries
                )
                results.append(result)
                if result.succeeded:
                    with sub_log.open() as handle:
                        for line in handle:
                            value = line.strip().rstrip(".")
                            if value:
                                out.write(f"{record_type.value}\t{value}\n")
                                total_lines += 1

        # Succeeds if any record-type query succeeded; FAILED only if all of them failed
        # (see RawOutput.combine) — a single flaky query never discards the others.
        return RawOutput.combine(
            self.name,
            combined_log,
            results,
            line_count=total_lines,
            duration_seconds=sum(result.duration_seconds for result in results),
        )

    def parse(self, raw: RawOutput) -> Iterator[DigResult]:
        if not raw.succeeded:
            return
        with raw.log_path.open() as handle:
            for line in handle:
                line = line.strip()
                if not line or "\t" not in line:
                    continue
                type_str, value = line.split("\t", 1)
                try:
                    record_type = DNSRecordType(type_str)
                except ValueError:
                    continue
                if value:
                    yield record_type, value

    def report(self, parsed: Iterable[DigResult], ctx: ScanContext) -> int:
        domain = ctx.target.scope.root_domains[0] if ctx.target.scope.root_domains else None
        if domain is None:
            return 0
        subdomain_id = ctx.repos.subdomains.get_id_by_name(domain)
        if subdomain_id is None:
            from reconmatrix.core.domain.subdomain import Subdomain

            subdomain_id = ctx.repos.subdomains.upsert(
                Subdomain(name=domain, source_plugins={self.name})
            )

        count = 0
        for record_type, value in parsed:
            ctx.repos.dns.upsert(
                DNSRecord(subdomain_name=domain, record_type=record_type, value=value),
                subdomain_id,
            )
            count += 1
        return count
