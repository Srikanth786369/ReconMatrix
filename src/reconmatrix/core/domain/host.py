"""IP address and live-host domain models."""

from __future__ import annotations

import ipaddress

from pydantic import BaseModel, Field, field_validator

from reconmatrix.core.enums import CloudProvider


class IPAddress(BaseModel):
    """A resolved IP address, optionally enriched with ASN/hosting/CDN metadata."""

    address: str
    is_ipv6: bool = False
    asn: int | None = None
    asn_org: str | None = None
    hosting_provider: str | None = None
    cloud_provider: CloudProvider | None = None
    is_cdn: bool = False
    reverse_dns: str | None = None

    @field_validator("address")
    @classmethod
    def _validate_address(cls, value: str) -> str:
        ip = ipaddress.ip_address(value.strip())
        return str(ip)

    def model_post_init(self, __context: object) -> None:
        self.is_ipv6 = isinstance(ipaddress.ip_address(self.address), ipaddress.IPv6Address)


class Host(BaseModel):
    """A live HTTP(S) host — the result of probing a resolved subdomain/IP."""

    url: str
    subdomain_name: str | None = None
    ip_address: str | None = None
    is_live: bool = True
    status_code: int | None = None
    title: str | None = None
    redirect_chain: list[str] = Field(default_factory=list)
    headers: dict[str, str] = Field(default_factory=dict)
    methods: set[str] = Field(default_factory=set)
    response_time_ms: float | None = None
