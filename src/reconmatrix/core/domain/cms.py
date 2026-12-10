"""CMS/framework detection domain model — a fingerprint result, never an exploit."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class CMSDetection(BaseModel):
    """A CMS/framework fingerprinted on a host.

    ``detection_methods`` records *how* it was recognised (header/cookie/generator/body),
    ``confidence`` is the accumulated 0-100 signal strength, and ``details`` holds optional
    extra enumeration (e.g. WordPress theme/plugins/REST/XML-RPC) gathered only when the
    user opts in via ``--wpscan-enum``.
    """

    host_url: str
    cms_name: str
    confidence: int
    detection_methods: list[str] = Field(default_factory=list)
    version: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)
