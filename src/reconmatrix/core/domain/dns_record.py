"""DNS record domain model."""

from __future__ import annotations

from pydantic import BaseModel

from reconmatrix.core.enums import DNSRecordType


class DNSRecord(BaseModel):
    """A single DNS record resolved for a subdomain."""

    subdomain_name: str
    record_type: DNSRecordType
    value: str
    ttl: int | None = None
