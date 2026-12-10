"""Detected-secret domain model — a credential-shaped string found during recon.

The raw secret value is never stored: only a masked rendering (for display) and a hash
(for deduplication) are persisted. A secret here is a *lead* for manual verification, not
a confirmed, validated credential.
"""

from __future__ import annotations

from pydantic import BaseModel


class Secret(BaseModel):
    secret_type: str
    masked_value: str
    value_hash: str  # dedup key — hash of the raw value; the raw is never persisted
    confidence: int = 0
    severity: str = "medium"  # critical | high | medium | low
    source: str  # where it was found (a URL, or "header:<host>")
    line_number: int | None = None
    # GitHub-style surrounding-code excerpt with the raw secret redacted to its masked form
    # (context for the viewer; the raw value is never persisted). None when unavailable.
    snippet: str | None = None
    source_plugin: str
