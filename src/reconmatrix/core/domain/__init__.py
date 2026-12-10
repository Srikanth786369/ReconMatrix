"""Pure domain models — Pydantic, no I/O, no dependency on application/infrastructure."""

from reconmatrix.core.domain.certificate import Certificate
from reconmatrix.core.domain.dns_record import DNSRecord
from reconmatrix.core.domain.finding import InterestingFinding
from reconmatrix.core.domain.host import Host, IPAddress
from reconmatrix.core.domain.port import Port
from reconmatrix.core.domain.screenshot import Screenshot
from reconmatrix.core.domain.service import Service
from reconmatrix.core.domain.subdomain import Subdomain
from reconmatrix.core.domain.target import Scope, Target
from reconmatrix.core.domain.technology import Technology
from reconmatrix.core.domain.url import URL
from reconmatrix.core.domain.waf import WAFResult
from reconmatrix.core.domain.whois import WhoisRecord

__all__ = [
    "URL",
    "Certificate",
    "DNSRecord",
    "Host",
    "IPAddress",
    "InterestingFinding",
    "Port",
    "Scope",
    "Screenshot",
    "Service",
    "Subdomain",
    "Target",
    "Technology",
    "WAFResult",
    "WhoisRecord",
]
