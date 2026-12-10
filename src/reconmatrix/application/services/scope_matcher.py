"""Checks whether a discovered hostname is actually in scope before anything else
touches it — wildcard roots expand, exact roots don't, and exclusions always win.
"""

from __future__ import annotations

import fnmatch
import ipaddress
from collections.abc import Iterable, Iterator

from reconmatrix.core.domain.subdomain import Subdomain
from reconmatrix.core.domain.target import Scope


class ScopeMatcher:
    def __init__(self, scope: Scope) -> None:
        self._scope = scope
        # Pre-parse the authorized networks and the IP/CIDR exclusions once.
        self._networks = [ipaddress.ip_network(cidr) for cidr in scope.ip_ranges]
        self._excluded_networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        self._excluded_globs: list[str] = []
        for pattern in scope.excluded_patterns:
            try:
                self._excluded_networks.append(ipaddress.ip_network(pattern, strict=False))
            except ValueError:
                self._excluded_globs.append(pattern)

    def is_in_scope(self, hostname: str) -> bool:
        """True if ``hostname`` (a DNS name or an IP literal) is authorized. An IP literal is
        matched against the explicitly-supplied CIDR ranges — never inferred from a resolved
        address — so a third-party IP a target happens to resolve to is not in scope."""
        hostname = hostname.strip().lower().rstrip(".").strip("[]")
        ip = _as_ip(hostname)
        if ip is not None:
            return self.ip_in_scope(ip)
        if self._is_excluded_host(hostname):
            return False
        for root in self._scope.root_domains:
            if hostname == root:
                return True
            if root in self._scope.wildcard_domains and hostname.endswith(f".{root}"):
                return True
        return False

    def ip_in_scope(self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address | str) -> bool:
        """True only when ``ip`` falls inside an explicitly-authorized CIDR and no IP/CIDR
        exclusion. A resolved IP is authorized for direct scanning *only* if the user
        supplied a range covering it — see docstring of :meth:`is_in_scope`."""
        addr = _as_ip(ip) if isinstance(ip, str) else ip
        if addr is None:
            return False
        if any(addr in network for network in self._excluded_networks):
            return False
        return any(addr in network for network in self._networks)

    def _is_excluded_host(self, hostname: str) -> bool:
        return any(fnmatch.fnmatch(hostname, pattern) for pattern in self._excluded_globs)


def _as_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def filter_in_scope_subdomains[T: Subdomain](subdomains: Iterable[T], scope: Scope) -> Iterator[T]:
    """Shared by every subdomain-enum plugin's ``report()`` — a tool reporting a
    substring match (e.g. ``m.testexample.com`` for target ``example.com``) must never
    reach the repository, regardless of which source found it.
    """
    matcher = ScopeMatcher(scope)
    return (s for s in subdomains if matcher.is_in_scope(s.name))
