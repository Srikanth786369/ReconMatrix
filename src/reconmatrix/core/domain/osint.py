"""OSINT-entry domain model — a publicly-published employee/organization signal (email,
social profile, phone, company name) found during recon."""

from __future__ import annotations

from pydantic import BaseModel


class OsintEntry(BaseModel):
    kind: str  # email | linkedin | github | gitlab | twitter | phone | company
    value: str
    handle: str | None = None
    source: str  # the host/URL it was found on
    source_plugin: str
