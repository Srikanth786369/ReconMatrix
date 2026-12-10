"""Service/version detection domain model, attached to an open port."""

from __future__ import annotations

from pydantic import BaseModel

from reconmatrix.core.enums import Protocol


class Service(BaseModel):
    """A detected service (e.g. nmap/whatweb banner-grab result) bound to a port."""

    ip_address: str
    port_number: int
    protocol: Protocol = Protocol.TCP
    service_name: str | None = None
    product: str | None = None
    version: str | None = None
    banner: str | None = None
    source_plugin: str
