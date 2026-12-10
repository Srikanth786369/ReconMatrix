"""Target and scope definitions — the input boundary of a scan."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

from pydantic import BaseModel, Field, field_validator

from reconmatrix.core.exceptions import ScopeError

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
# Glob host patterns for exclusions: hostname characters plus the glob metacharacters.
_EXCLUSION = re.compile(r"^[a-z0-9.*?\-\[\]]+$")


def normalize_target(raw: str) -> str:
    """Validate a user-supplied target and return its canonical apex form.

    Accepts ``example.com``, ``*.example.com``, ``Example.COM.``, and a pasted URL
    (``https://example.com/path`` → ``example.com``); internationalized names are IDNA-
    encoded. Raises :class:`ScopeError` with an actionable message for anything else — the
    pipeline is rooted on a domain, so an IP/CIDR, a single-label name, or a malformed
    string must never silently become a "root domain" that plugins then act on.
    """
    value = (raw or "").strip()
    if not value:
        raise ScopeError("target is empty — give a domain such as example.com")
    if "://" in value:
        value = urlsplit(value).hostname or ""
    value = value.strip().lower().rstrip(".")
    value = value.removeprefix("*.")
    host = value.split("/", 1)[0]
    if ":" in host and not host.startswith("["):
        host = host.rsplit(":", 1)[0]  # drop a :port suffix
    try:
        ipaddress.ip_network(host.strip("[]"), strict=False)
    except ValueError:
        pass
    else:
        raise ScopeError(
            f"{raw!r} is an IP address/CIDR range — ReconMatrix scans are rooted on a domain "
            "(e.g. example.com); IP/CIDR scopes are not supported"
        )
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ScopeError(f"{raw!r} is not a valid domain name ({exc})") from exc
    labels = host.split(".")
    if len(labels) < 2 or not all(_LABEL.match(label) for label in labels):
        raise ScopeError(
            f"{raw!r} is not a valid domain — expected a name like example.com or "
            "*.example.com (letters, digits, hyphens; at least two labels)"
        )
    if labels[-1].isdigit():
        raise ScopeError(f"{raw!r} is not a valid domain — the top-level label is numeric")
    return host


def normalize_exclusion(pattern: str) -> str:
    """Validate one exclusion glob (``*.internal.example.com``, ``dev?.example.com``), or an
    IP address / CIDR exclusion (``10.0.0.5``, ``10.0.0.0/8``, ``2001:db8::/32``)."""
    value = pattern.strip().lower().rstrip(".")
    try:  # an IP/CIDR exclusion is kept in canonical CIDR form so it matches by network
        return str(ipaddress.ip_network(value, strict=False))
    except ValueError:
        pass
    if not value or not _EXCLUSION.match(value):
        raise ScopeError(
            f"invalid exclusion pattern {pattern!r} — use a host glob such as "
            "*.internal.example.com, or an IP/CIDR such as 10.0.0.0/8"
        )
    return value


def normalize_ip_scope(raw: str) -> str:
    """Validate a single IPv4/IPv6 address or CIDR range and return its canonical CIDR form
    (a bare address becomes a /32 or /128). Raises :class:`ScopeError` otherwise."""
    value = (raw or "").strip()
    if "://" in value:  # tolerate a pasted URL/host:port form
        value = urlsplit(value).hostname or value
    value = value.strip().strip("[]")
    try:
        return str(ipaddress.ip_network(value, strict=False))
    except ValueError as exc:
        raise ScopeError(f"{raw!r} is not a valid IP address or CIDR range ({exc})") from exc


def classify_scope_entry(raw: str) -> tuple[str, str]:
    """Classify one scope entry as ``("domain", apex)`` or ``("ip", cidr)``.

    Accepts a bare domain (``example.com``), a wildcard (``*.example.com``), a URL
    (``https://example.com/path`` → host ``example.com``), an IP (``1.2.3.4``), or a CIDR
    range (``10.0.0.0/24``). An IP/CIDR is tried first (both forms extract the host, so an
    IP-hosted URL is still an IP scope); anything else is validated as a domain, which
    normalizes a URL/host:port to its hostname only — the scope is always the host, never a
    path or port, so a URL never silently broadens scope. Raises :class:`ScopeError` for
    anything that is neither a valid network nor a valid domain.
    """
    value = (raw or "").strip()
    if not value:
        raise ScopeError("empty scope entry — give a domain, URL, IP address, or CIDR range")
    try:
        return "ip", normalize_ip_scope(value)
    except ScopeError:
        return "domain", normalize_target(value)


class Scope(BaseModel):
    """Defines what is in/out of scope for a scan.

    ``root_domains`` are apex domains the scan is allowed to expand into subdomains of;
    ``wildcard_domains`` is the subset of those where subdomain enumeration is
    authorized (in practice, all of them — see ``Target.from_string``). A root domain
    not in ``wildcard_domains`` is treated as a single fixed host.
    ``excluded_patterns`` are glob-style host patterns (e.g. ``*.internal.example.com``)
    that must never be scanned even if discovered.
    """

    root_domains: list[str] = Field(default_factory=list)
    wildcard_domains: set[str] = Field(default_factory=set)
    ip_ranges: list[str] = Field(default_factory=list)
    excluded_patterns: list[str] = Field(default_factory=list)
    # Opt-in gate for discovering neighbouring IPs via the target's ASNs. Default False:
    # even with the setting enabled, the ASN-expansion plugin refuses to run against a
    # scope that hasn't explicitly authorised it, so a shared-hosting / CDN ASN never
    # pulls unrelated tenants into the scan.
    allow_asn_expansion: bool = False

    @field_validator("root_domains")
    @classmethod
    def _lowercase_domains(cls, value: list[str]) -> list[str]:
        return [d.strip().lower().rstrip(".") for d in value]

    @field_validator("ip_ranges")
    @classmethod
    def _validate_ip_ranges(cls, value: list[str]) -> list[str]:
        # Canonicalize to CIDR form so matching and dedup are exact (``1.2.3.4`` → /32).
        return [str(ipaddress.ip_network(cidr, strict=False)) for cidr in value]


class Target(BaseModel):
    """The raw target string the user supplied, parsed into a Scope."""

    raw_input: str
    scope: Scope

    @classmethod
    def from_string(cls, raw_input: str, excluded_patterns: list[str] | None = None) -> Target:
        """Parse ``example.com`` or ``*.example.com`` into a Target with a Scope.

        The ``*.`` prefix controls subdomain enumeration:

        * ``*.example.com`` authorizes subdomain enumeration — the apex **and** every
          discovered subdomain are in scope, and the subdomain-enum tools run.
        * ``example.com`` (bare) is a single-host scope — only the apex itself is in
          scope, and the subdomain-enum tools are skipped.

        ``excluded_patterns`` are optional glob-style host patterns (from the scan
        wizard's exclusions prompt) that must never be scanned even if discovered;
        omitting them preserves the historical zero-exclusion behaviour.

        Raises :class:`ScopeError` for a malformed target or exclusion (see
        :func:`normalize_target`).
        """
        kind, value = classify_scope_entry(raw_input)
        excluded = [normalize_exclusion(p) for p in excluded_patterns or []]
        if kind == "ip":
            scope = Scope(ip_ranges=[value], excluded_patterns=excluded)
        else:
            # Only the ``*.`` wildcard form authorizes subdomain enumeration; a bare
            # domain is a single fixed host (apex only).
            wildcard = {value} if raw_input.strip().startswith("*.") else set()
            scope = Scope(
                root_domains=[value], wildcard_domains=wildcard, excluded_patterns=excluded
            )
        return cls(raw_input=raw_input, scope=scope)

    @classmethod
    def from_entries(
        cls, raw_entries: list[str], excluded_patterns: list[str] | None = None
    ) -> Target:
        """Build one Target from several authorized entries — domains and/or IP/CIDR
        ranges. Each entry is validated and classified; the raw_input records them joined by
        commas. Raises :class:`ScopeError` on the first invalid entry (callers that want
        per-entry isolation validate entries themselves first)."""
        if not raw_entries:
            raise ScopeError("no scope entries given")
        domains: list[str] = []
        ip_ranges: list[str] = []
        for entry in raw_entries:
            kind, value = classify_scope_entry(entry)
            (domains if kind == "domain" else ip_ranges).append(value)
        # Preserve order, drop duplicates.
        domains = list(dict.fromkeys(domains))
        ip_ranges = list(dict.fromkeys(ip_ranges))
        scope = Scope(
            root_domains=domains,
            wildcard_domains=set(domains),
            ip_ranges=ip_ranges,
            excluded_patterns=[normalize_exclusion(p) for p in excluded_patterns or []],
        )
        return cls(raw_input=", ".join(raw_entries), scope=scope)
