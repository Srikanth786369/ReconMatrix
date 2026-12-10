"""Cloud-provider / CDN heuristics applied to whatever org/network text an IP whois
lookup returned. No paid API required — this is deliberately keyword-based so the
framework's "ASN, Cloud Provider, CDN" detection works with zero configuration.
"""

from __future__ import annotations

import re

from reconmatrix.core.enums import CloudProvider

_PROVIDER_KEYWORDS: list[tuple[re.Pattern[str], CloudProvider, bool]] = [
    (re.compile(r"cloudflare", re.I), CloudProvider.CLOUDFLARE, True),
    (re.compile(r"akamai", re.I), CloudProvider.AKAMAI, True),
    (re.compile(r"fastly", re.I), CloudProvider.FASTLY, True),
    (re.compile(r"amazon|\baws\b|\bec2\b", re.I), CloudProvider.AWS, False),
    (re.compile(r"google|\bgcp\b", re.I), CloudProvider.GCP, False),
    (re.compile(r"microsoft|azure", re.I), CloudProvider.AZURE, False),
    (re.compile(r"digitalocean|digital ocean", re.I), CloudProvider.DIGITALOCEAN, False),
    (re.compile(r"\bovh\b", re.I), CloudProvider.OVH, False),
    (re.compile(r"oracle|\boc-|bmc-oracle", re.I), CloudProvider.ORACLE, False),
    (re.compile(r"alibaba|aliyun|alicloud", re.I), CloudProvider.ALIBABA, False),
    (re.compile(r"hetzner", re.I), CloudProvider.HETZNER, False),
    (re.compile(r"linode|akamai connected cloud", re.I), CloudProvider.LINODE, False),
]


def classify_provider(org_text: str | None) -> tuple[CloudProvider | None, bool]:
    """Return (cloud_provider, is_cdn) guessed from an ASN/org/netname string."""
    if not org_text:
        return None, False
    for pattern, provider, is_cdn in _PROVIDER_KEYWORDS:
        if pattern.search(org_text):
            return provider, is_cdn
    return None, False


# Reverse-DNS (PTR) hostname suffixes are a strong, keyword-independent provider/CDN
# signal: an IP whose PTR ends in ``.cloudfront.net`` is an AWS CloudFront *edge* (CDN),
# while ``.compute.amazonaws.com`` is an EC2 *origin*. Ordered CDN-first so an edge is
# classified as a CDN even when the same provider also runs origin infra.
_REVERSE_DNS_PATTERNS: list[tuple[re.Pattern[str], CloudProvider, bool]] = [
    (re.compile(r"\.cloudfront\.net$", re.I), CloudProvider.AWS, True),
    (
        re.compile(r"\.(?:akamai(?:technologies|edge|hd)?|akamai)\.(?:net|com)$", re.I),
        CloudProvider.AKAMAI,
        True,
    ),
    (re.compile(r"\.(?:edgekey|edgesuite|akamaiedge)\.net$", re.I), CloudProvider.AKAMAI, True),
    (re.compile(r"\.fastly(?:lb)?\.net$", re.I), CloudProvider.FASTLY, True),
    (re.compile(r"\.cloudflare\.(?:com|net)$", re.I), CloudProvider.CLOUDFLARE, True),
    (re.compile(r"\.compute\.amazonaws\.com$|\.amazonaws\.com$", re.I), CloudProvider.AWS, False),
    (
        re.compile(r"\.googleusercontent\.com$|\.1e100\.net$|\.google\.com$", re.I),
        CloudProvider.GCP,
        False,
    ),
    (
        re.compile(r"\.cloudapp\.(?:net|azure\.com)$|\.azure\.com$", re.I),
        CloudProvider.AZURE,
        False,
    ),
    (re.compile(r"\.digitalocean\.com$", re.I), CloudProvider.DIGITALOCEAN, False),
    (re.compile(r"\.oraclecloud\.com$|\.oracle\.com$", re.I), CloudProvider.ORACLE, False),
    (re.compile(r"\.aliyun\.com$|\.alibaba\.com$", re.I), CloudProvider.ALIBABA, False),
    (
        re.compile(r"\.your-server\.de$|\.hetzner\.(?:com|de|cloud)$", re.I),
        CloudProvider.HETZNER,
        False,
    ),
    (
        re.compile(r"\.linode(?:usercontent)?\.com$|\.members\.linode\.com$", re.I),
        CloudProvider.LINODE,
        False,
    ),
]

# AWS/GCP-style region token embedded in a PTR, e.g. ``ec2-…​.us-west-2.compute.amazonaws.com``.
_REGION_IN_PTR = re.compile(r"\b([a-z]{2}-[a-z]+-\d)\b", re.I)


def classify_reverse_dns(ptr: str | None) -> tuple[CloudProvider | None, bool]:
    """Return (cloud_provider, is_cdn) inferred from a reverse-DNS (PTR) hostname."""
    if not ptr:
        return None, False
    host = ptr.strip().rstrip(".")
    for pattern, provider, is_cdn in _REVERSE_DNS_PATTERNS:
        if pattern.search(host):
            return provider, is_cdn
    return None, False


def region_from_reverse_dns(ptr: str | None) -> str | None:
    """Best-effort cloud region extracted from a PTR hostname (``us-west-2``, ...)."""
    if not ptr:
        return None
    match = _REGION_IN_PTR.search(ptr)
    return match.group(1).lower() if match else None
