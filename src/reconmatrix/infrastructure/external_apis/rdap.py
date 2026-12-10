"""RDAP fallback client for WHOIS data.

RDAP (RFC 7482/9083) is the structured-JSON successor to port-43 WHOIS. When the local
``whois`` binary is missing or its server errors out, the whois/ip-enrichment plugins fall
back to RDAP over HTTPS so registration and network-ownership intelligence is still
collected.

To keep the plugins' existing best-effort text parsers unchanged, this module renders the
RDAP JSON back into the handful of ``Field: value`` lines those parsers already recognise
(``Registrar:``/``Creation Date:``/``Name Server:`` for domains, ``NetName:``/``OrgName:``
for IPs) — the plugin only has to decide *whether* to call RDAP, not how to parse a second
format.

IP queries are resolved through the IANA bootstrap redirector first, then each of the five
RIRs (ARIN, RIPE, APNIC, LACNIC, AFRINIC) in turn, so an IP in any region resolves even if
the bootstrap service is unavailable. Everything uses the stdlib (no new dependency) and
fails closed to ``None`` on any error — RDAP is a best-effort enrichment, never fatal.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from collections.abc import Sequence
from typing import Any

_USER_AGENT = "ReconMatrix-Recon/0.1 (+https://github.com/reconmatrix/reconmatrix-recon)"
_ACCEPT = "application/rdap+json"

_DOMAIN_ENDPOINTS: tuple[str, ...] = ("https://rdap.org/domain/{q}",)

# IANA bootstrap first (redirects to the authoritative RIR), then each RIR directly.
_IP_ENDPOINTS: tuple[str, ...] = (
    "https://rdap.org/ip/{q}",
    "https://rdap.arin.net/registry/ip/{q}",
    "https://rdap.db.ripe.net/ip/{q}",
    "https://rdap.apnic.net/ip/{q}",
    "https://rdap.lacnic.net/rdap/ip/{q}",
    "https://rdap.afrinic.net/rdap/ip/{q}",
)


def _get_json(url: str, timeout: float) -> dict[str, Any] | None:
    request = urllib.request.Request(
        url, headers={"User-Agent": _USER_AGENT, "Accept": _ACCEPT}
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            if response.status != 200:
                return None
            data = json.loads(response.read())
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _first_available(endpoints: Sequence[str], query: str, timeout: float) -> dict[str, Any] | None:
    for template in endpoints:
        data = _get_json(template.format(q=query), timeout)
        if data:
            return data
    return None


def _vcard_full_name(entity: dict[str, Any]) -> str | None:
    """Pull the formatted name (``fn``) out of an RDAP entity's jCard, e.g. the registrar
    or organisation name."""
    vcard = entity.get("vcardArray")
    if not isinstance(vcard, list) or len(vcard) < 2 or not isinstance(vcard[1], list):
        return None
    for field in vcard[1]:
        if isinstance(field, list) and len(field) >= 4 and field[0] == "fn" and field[3]:
            return str(field[3]).strip() or None
    return None


def _entity_name_by_role(entities: Any, *roles: str) -> str | None:
    if not isinstance(entities, list):
        return None
    for role in roles:
        for entity in entities:
            if isinstance(entity, dict) and role in (entity.get("roles") or []):
                name = _vcard_full_name(entity)
                if name:
                    return name
    return None


def _event_date(events: Any, action: str) -> str | None:
    if not isinstance(events, list):
        return None
    for event in events:
        if not isinstance(event, dict) or event.get("eventAction") != action:
            continue
        if event.get("eventDate"):
            return str(event["eventDate"])
    return None


def domain_rdap_to_whois_text(data: dict[str, Any]) -> str:
    """Render a domain RDAP object as whois-style ``Field: value`` lines."""
    lines: list[str] = []
    registrar = _entity_name_by_role(data.get("entities"), "registrar")
    if registrar:
        lines.append(f"Registrar: {registrar}")
    created = _event_date(data.get("events"), "registration")
    if created:
        lines.append(f"Creation Date: {created}")
    expiry = _event_date(data.get("events"), "expiration")
    if expiry:
        lines.append(f"Registry Expiry Date: {expiry}")
    nameservers = data.get("nameservers")
    if isinstance(nameservers, list):
        for nameserver in nameservers:
            if isinstance(nameserver, dict) and nameserver.get("ldhName"):
                lines.append(f"Name Server: {nameserver['ldhName']}")
    return "\n".join(lines) + "\n" if lines else ""


def ip_rdap_to_whois_text(data: dict[str, Any]) -> str:
    """Render an IP-network RDAP object as whois-style ``Field: value`` lines."""
    lines: list[str] = []
    netname = data.get("name")
    if netname:
        lines.append(f"NetName: {netname}")
    org = _entity_name_by_role(data.get("entities"), "registrant", "administrative", "abuse")
    if org:
        lines.append(f"OrgName: {org}")
    return "\n".join(lines) + "\n" if lines else ""


def fetch_domain_rdap_text(domain: str, timeout: float) -> str | None:
    """Fetch domain RDAP and render it as whois-style text, or ``None`` on any failure."""
    data = _first_available(_DOMAIN_ENDPOINTS, domain, timeout)
    if data is None:
        return None
    return domain_rdap_to_whois_text(data) or None


def fetch_ip_rdap_text(ip: str, timeout: float) -> str | None:
    """Fetch IP RDAP (bootstrap then the five RIRs) rendered as whois-style text, or
    ``None`` on any failure."""
    data = _first_available(_IP_ENDPOINTS, ip, timeout)
    if data is None:
        return None
    return ip_rdap_to_whois_text(data) or None
