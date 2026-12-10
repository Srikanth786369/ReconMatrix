"""WHOIS domain model."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel


class WhoisRecord(BaseModel):
    """WHOIS registration details for a root domain."""

    domain: str
    registrar: str | None = None
    created_date: datetime | None = None
    expiry_date: datetime | None = None
    name_servers: list[str] = []
    raw: dict[str, str] = {}
