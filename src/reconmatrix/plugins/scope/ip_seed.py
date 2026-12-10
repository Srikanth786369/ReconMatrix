"""Seeds IP records from explicitly-authorized IP/CIDR scope.

ReconMatrix is domain-rooted, so the IP-native plugins (naabu, nmap) read their targets from
the ``ip_address`` table, which is normally populated by DNS resolution. When the user
authorizes an IP or CIDR range directly, there is no DNS step, so this plugin inserts the
in-scope addresses itself:

* a bare address (``/32``/``/128``) or a range no larger than ``scope.max_ip_expansion`` is
  expanded to individual IP rows (host addresses only — network/broadcast excluded);
* a larger range is **not** pre-expanded (a /8 is 16M hosts); its CIDR is recorded so naabu
  can scan it natively, and the oversize is reported as a plugin-run note.

Only ranges the user supplied are ever seeded — a resolved IP is never promoted to a scope
of its own. Every seeded address is re-checked against exclusions.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Iterator

from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.application.services.scope_matcher import ScopeMatcher
from reconmatrix.core.domain.host import IPAddress
from reconmatrix.core.enums import PipelineStage


class IpScopeSeedPlugin(Plugin[IPAddress]):
    name = "ip-scope-seed"
    stage = PipelineStage.IP_SCOPE_SEED
    requires_binary = None
    timeout_seconds = 30
    max_retries = 0

    def prepare(self, ctx: ScanContext) -> Command | None:
        if not ctx.target.scope.ip_ranges:
            return None  # no authorized IP scope → nothing to seed
        return Command(plugin_name=self.name, argv=["ip-scope-seed"])

    async def run(self, command: Command, ctx: ScanContext) -> RawOutput:
        log_path = ctx.workspace.raw_log_path(self.name)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        max_expansion = ctx.config.scope.max_ip_expansion if ctx.config else 1024
        matcher = ScopeMatcher(ctx.target.scope)

        seeded: list[str] = []
        oversize: list[str] = []
        for cidr in ctx.target.scope.ip_ranges:
            network = ipaddress.ip_network(cidr)
            hosts = _iter_scoped_hosts(network, matcher)
            if network.num_addresses > max_expansion and network.prefixlen not in (32, 128):
                oversize.append(cidr)
                continue
            seeded.extend(str(ip) for ip in hosts)

        with log_path.open("w") as out:
            for address in dict.fromkeys(seeded):
                out.write(address + "\n")

        raw = RawOutput(
            plugin_name=self.name,
            log_path=log_path,
            exit_code=0,
            duration_seconds=0.0,
            line_count=len(seeded),
        )
        if oversize:
            raw.note = (
                f"{len(oversize)} range(s) exceed max_ip_expansion "
                f"({max_expansion}); not pre-expanded, scanned natively: {', '.join(oversize)}"
            )
        return raw

    def parse(self, raw: RawOutput) -> Iterator[IPAddress]:
        if not raw.log_path.exists():
            return
        with raw.log_path.open() as handle:
            for line in handle:
                address = line.strip()
                if address:
                    yield IPAddress(address=address, is_ipv6=":" in address)

    def report(self, parsed: Iterable[IPAddress], ctx: ScanContext) -> int:
        count = 0
        for ip in parsed:
            ctx.repos.ips.upsert(ip)
            count += 1
        return count


def _iter_scoped_hosts(
    network: ipaddress.IPv4Network | ipaddress.IPv6Network, matcher: ScopeMatcher
) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    # A single-address network has no .hosts() on some versions; handle /32 and /128.
    addrs: list[ipaddress.IPv4Address | ipaddress.IPv6Address]
    if network.num_addresses == 1:  # noqa: SIM108 - clearer than a long ternary
        addrs = [network.network_address]
    else:
        addrs = list(network.hosts())
    return [ip for ip in addrs if matcher.ip_in_scope(ip)]
