"""ASN/CIDR expansion — opt-in neighbour-IP discovery via public BGP data.

For every ASN that already has ``>= min_in_scope_ips`` of its addresses represented in
this scan, query a public BGP lookup (RIPEstat, no auth) for the full list of prefixes
that ASN announces, expand up to ``max_ips`` addresses from those prefixes, and insert
them as :class:`IPAddress` rows tagged ``source_plugin="asn-expand"`` so downstream
plugins (naabu, nmap) can scan them. Every candidate stays tagged so it can be
distinguished from DNS-resolved IPs in the report.

**Scope gates — all must pass before any expansion happens:**

1. ``settings.asn_expand.enabled`` is True (opt-in at the settings layer).
2. ``ctx.target.scope.allow_asn_expansion`` is True (explicit per-scan authorisation).
3. The ASN is **not** on the shared-hosting / CDN deny-list (otherwise one target behind
   Cloudflare would pull in millions of unrelated IPs).
4. The ASN has already contributed ``>= min_in_scope_ips`` addresses to the scan, i.e.
   it appears to be a genuinely-owned ASN rather than an edge/CDN termination.

Nothing here weakens scope matching or retry/backoff. Expanded IPs go through the same
exclusion rules the regular scope matcher applies.
"""

from __future__ import annotations

import ipaddress
import json
import urllib.error
import urllib.request
from collections.abc import Iterable, Iterator
from typing import Any

from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.application.services.scope_matcher import ScopeMatcher
from reconmatrix.core.domain.host import IPAddress
from reconmatrix.core.enums import PipelineStage

# Shared-hosting / CDN / hyperscaler ASNs whose prefix tree is virtually never aligned
# with a single target. Expanding one of these would silently pull unrelated tenants
# into scope. Matched case-insensitively as a substring of the enriched ``asn_org``.
_CDN_HYPERSCALER_SUBSTRINGS: frozenset[str] = frozenset(
    s.lower()
    for s in (
        "CLOUDFLARE",
        "AKAMAI",
        "FASTLY",
        "AMAZON",
        "AMAZON-02",
        "AWS",
        "GOOGLE",
        "GOOGLE-CLOUD",
        "MICROSOFT",
        "AZURE",
        "APPLE",
        "DIGITALOCEAN",
        "LINODE",
        "OVH",
        "HETZNER",
        "SOFTLAYER",
        "ALIBABA",
        "TENCENT",
        "RACKSPACE",
        "LEASEWEB",
        "CLOUDFRONT",
        "COGENT",
        "LEVEL3",
        "LUMEN",
    )
)
_BGPVIEW_URL = "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}"
_LOOKUP_TIMEOUT = 15


def _is_shared_hosting(asn_org: str | None) -> bool:
    if not asn_org:
        return False
    low = asn_org.lower()
    return any(needle in low for needle in _CDN_HYPERSCALER_SUBSTRINGS)


def _fetch_prefixes(asn: int) -> list[str]:
    """Return the IPv4/IPv6 prefixes RIPEstat says the ASN announces. ``[]`` on failure."""
    url = _BGPVIEW_URL.format(asn=asn)
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "reconmatrix-asn-expand/1.0"})
        with urllib.request.urlopen(req, timeout=_LOOKUP_TIMEOUT) as resp:
            body = resp.read()
    except (urllib.error.URLError, TimeoutError, OSError):
        return []
    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        return []
    data = payload.get("data") or {}
    rows = data.get("prefixes") or []
    out: list[str] = []
    for row in rows:
        prefix = row.get("prefix")
        if isinstance(prefix, str):
            try:
                ipaddress.ip_network(prefix, strict=False)
            except ValueError:
                continue
            out.append(prefix)
    return out


class AsnExpandPlugin(Plugin[IPAddress]):
    name = "asn-expand"
    stage = PipelineStage.IP_ENRICHMENT  # runs after ip-enrichment so ASNs are in the repo
    requires_binary = None
    timeout_seconds = 120
    max_retries = 0
    weight = 1

    def skip_reason(self, ctx: ScanContext) -> str:
        cfg = getattr(ctx.config, "asn_expand", None) if ctx.config else None
        scope = ctx.target.scope
        if cfg is None or not cfg.enabled:
            return "ASN expansion disabled in settings (asn_expand.enabled = false)"
        if not scope.allow_asn_expansion:
            return (
                "ASN expansion requires explicit scope authorisation "
                "(scope.allow_asn_expansion = true)"
            )
        return "no eligible ASNs discovered yet for expansion"

    def prepare(self, ctx: ScanContext) -> Command | None:
        cfg = getattr(ctx.config, "asn_expand", None) if ctx.config else None
        if cfg is None or not cfg.enabled:
            return None
        if not ctx.target.scope.allow_asn_expansion:
            return None
        if not ctx.repos.ips.list_all():
            return None
        return Command(plugin_name=self.name, argv=[self.name])

    async def run(self, command: Command, ctx: ScanContext) -> RawOutput:
        import asyncio

        log_path = ctx.workspace.raw_log_path(self.name)
        log_path.parent.mkdir(parents=True, exist_ok=True)

        cfg = ctx.config.asn_expand
        max_ips = max(1, int(cfg.max_ips))
        min_in_scope = max(1, int(cfg.min_in_scope_ips))

        # Count in-scope IPs per ASN. Cross-reference ``asn`` (number) and ``asn_org``.
        ips = ctx.repos.ips.list_all()
        by_asn: dict[int, dict[str, Any]] = {}
        for ip in ips:
            if ip.asn is None:
                continue
            bucket = by_asn.setdefault(
                ip.asn, {"count": 0, "org": ip.asn_org, "already": set()}
            )
            bucket["count"] = int(bucket["count"]) + 1
            bucket["already"].add(ip.address)

        matcher = ScopeMatcher(ctx.target.scope)
        added: list[str] = []
        notes: list[str] = []
        with log_path.open("w") as out:
            for asn, info in by_asn.items():
                count = int(info["count"])
                org = str(info["org"] or "")
                already: set[str] = info["already"]
                if count < min_in_scope:
                    out.write(f"SKIP AS{asn} ({org}): only {count} in-scope IPs < {min_in_scope}\n")
                    continue
                if _is_shared_hosting(org):
                    out.write(f"SKIP AS{asn} ({org}): shared-hosting / CDN deny-listed\n")
                    continue
                prefixes = await asyncio.to_thread(_fetch_prefixes, asn)
                out.write(f"AS{asn} ({org}): {len(prefixes)} announced prefix(es)\n")
                if not prefixes:
                    continue
                for prefix in prefixes:
                    try:
                        network = ipaddress.ip_network(prefix, strict=False)
                    except ValueError:
                        continue
                    # Skip oversize blocks — never expand anything bigger than /24 IPv4 or
                    # /120 IPv6 (256 addresses). Big ASN prefixes stay as inventory only.
                    if (network.version != 6 and network.prefixlen < 24) or (
                        network.version == 6 and network.prefixlen < 120
                    ):
                        out.write(
                            f"  SKIP {prefix}: oversize block, not expanded "
                            "(use scope.ip_ranges to opt it in explicitly)\n"
                        )
                        continue
                    for host in _iter_hosts(network, matcher):
                        if len(added) >= max_ips:
                            notes.append(
                                f"max_ips={max_ips} reached; truncated at AS{asn}"
                            )
                            break
                        address = str(host)
                        if address in already:
                            continue
                        already.add(address)
                        added.append(address)
                        out.write(f"  + {address}\n")
                    if len(added) >= max_ips:
                        break
                if len(added) >= max_ips:
                    break
            out.write(f"TOTAL candidates added: {len(added)}\n")

        raw = RawOutput(
            plugin_name=self.name,
            log_path=log_path,
            exit_code=0,
            duration_seconds=0.0,
            line_count=len(added),
        )
        if notes:
            raw.note = "; ".join(notes)
        return raw

    def parse(self, raw: RawOutput) -> Iterator[IPAddress]:
        if not raw.log_path.exists():
            return
        with raw.log_path.open() as handle:
            for line in handle:
                stripped = line.strip()
                if not stripped.startswith("+ "):
                    continue
                address = stripped[2:].strip()
                try:
                    is_ipv6 = ":" in address
                    yield IPAddress(address=address, is_ipv6=is_ipv6)
                except ValueError:
                    continue

    def report(self, parsed: Iterable[IPAddress], ctx: ScanContext) -> int:
        count = 0
        for ip in parsed:
            ctx.repos.ips.upsert(ip)
            count += 1
        return count


def _iter_hosts(
    network: ipaddress.IPv4Network | ipaddress.IPv6Network, matcher: ScopeMatcher
) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Host addresses inside ``network`` that survive the scope exclusions."""
    hosts: list[ipaddress.IPv4Address | ipaddress.IPv6Address]
    hosts = [network.network_address] if network.num_addresses == 1 else list(network.hosts())
    return [ip for ip in hosts if matcher.ip_in_scope(ip)]
