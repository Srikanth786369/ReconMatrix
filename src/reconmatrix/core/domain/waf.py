"""WAF detection domain model."""

from __future__ import annotations

from pydantic import BaseModel


class WAFResult(BaseModel):
    """Result of a WAF-fingerprinting probe (e.g. wafw00f) against a host."""

    host_url: str
    name: str | None = None
    detected: bool = False
    source_plugin: str
