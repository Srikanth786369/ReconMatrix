"""Canonicalization for subdomains, IPs, and URLs — applied before anything is handed to
a repository, so the dedup unique-constraints always see the same representation for
what is semantically the same value.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

_HOSTNAME_RE = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$")
_MULTI_SLASH_RE = re.compile(r"(?<!:)/{2,}")


def normalize_subdomain(name: str) -> str:
    return name.strip().lower().rstrip(".")


def sha1_hash(value: str) -> str:
    """Stable hex SHA-1 of ``value`` — a compact identity/dedup key for normalized URLs,
    response bodies, favicons, etc. Identity use only (``usedforsecurity=False``), never a
    security primitive."""
    return hashlib.sha1(value.encode("utf-8", errors="replace"), usedforsecurity=False).hexdigest()


def is_valid_hostname(name: str) -> bool:
    """Guards against garbage lines some tools emit (e.g. assetfinder occasionally
    passes through a certificate subject like ``foo@example.com`` verbatim)."""
    return len(name) <= 253 and bool(_HOSTNAME_RE.match(name))


def normalize_ip(address: str) -> str:
    return str(ipaddress.ip_address(address.strip()))


_DEFAULT_PORTS = {"http": "80", "https": "443"}


def normalize_url(raw_url: str) -> str:
    """Canonical form used as the dedup key: lowercase scheme/host, drop default
    ports, drop fragments, strip trailing slash on bare paths, sort query params.

    Raises ``ValueError`` for anything not http(s) — URL-collection tools (gau,
    waybackurls, waymore, katana) pull from Wayback/CommonCrawl archives that also
    contain ``ftp://``, ``mailto:``, ``javascript:`` etc., which aren't part of this
    tool's HTTP attack surface and must never reach ``URL`` (whose scheme validator
    would otherwise reject them past this point, mid-plugin, with a raw
    ``ValidationError``).
    """
    parts = urlsplit(raw_url.strip())
    scheme = parts.scheme.lower() or "http"
    if scheme not in ("http", "https"):
        raise ValueError(f"unsupported URL scheme: {scheme!r}")
    host = parts.hostname or ""
    host = host.lower()
    if parts.port and str(parts.port) != _DEFAULT_PORTS.get(scheme):
        host = f"{host}:{parts.port}"

    path = parts.path or "/"
    # Collapse runs of slashes (``/a//b///c`` -> ``/a/b/c``) so archive-sourced URLs that
    # differ only in redundant slashes dedup to one entry — except the ``//`` of a scheme
    # embedded in the path (``/proxy/https://x/y``), which is part of the value.
    path = _MULTI_SLASH_RE.sub("/", path)
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")

    query_pairs = sorted(
        (pair for pair in parts.query.split("&") if pair),
    )
    query = "&".join(query_pairs)

    return urlunsplit((scheme, host, path, query, ""))
