"""Subdomain domain model."""

from __future__ import annotations

import re
from datetime import UTC, datetime

from pydantic import BaseModel, Field, field_validator

# Characters that must never appear in a hostname. Enumerated names come from parsing
# third-party sources (crt.sh certificate SANs, tool stdout) and are later joined with "\n"
# and piped to downstream tools via stdin, or embedded in reports — so an embedded newline,
# tab, control char, slash or backslash is both invalid DNS and a potential injection vector
# (an extra, attacker-chosen probe target smuggled into a tool's stdin host list). Rejected
# outright. Wildcards (``*.example.com``) and underscores (``_dmarc``) remain valid.
_INVALID_NAME_CHARS = re.compile(r"[\s/\\\x00-\x1f\x7f]")


class Subdomain(BaseModel):
    """A discovered subdomain, tagged with which plugin(s) found it.

    ``source_plugins`` accumulates provenance across tools (e.g. {"subfinder", "crtsh"})
    so repeated discovery merges rather than duplicates — enforced by a unique
    ``(scan_id, name)`` constraint at the persistence layer.
    """

    name: str
    source_plugins: set[str] = Field(default_factory=set)
    first_seen: datetime = Field(default_factory=lambda: datetime.now(UTC))
    tags: set[str] = Field(default_factory=set)

    @field_validator("name")
    @classmethod
    def _normalize_name(cls, value: str) -> str:
        normalized = value.strip().lower().rstrip(".")
        if not normalized or _INVALID_NAME_CHARS.search(normalized):
            raise ValueError(f"invalid subdomain name: {value!r}")
        return normalized
