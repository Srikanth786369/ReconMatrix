"""Open port domain model."""

from __future__ import annotations

from pydantic import BaseModel, field_validator

from reconmatrix.core.enums import Protocol


class Port(BaseModel):
    """An open port discovered on a host IP."""

    ip_address: str
    port_number: int
    protocol: Protocol = Protocol.TCP
    state: str = "open"
    source_plugin: str

    @field_validator("port_number")
    @classmethod
    def _validate_port_range(cls, value: int) -> int:
        if not (0 < value < 65536):
            raise ValueError(f"port out of range: {value}")
        return value
