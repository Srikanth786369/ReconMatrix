"""Interesting-artifact domain model — exposure findings that are recon artifacts, not
vulnerability verdicts (e.g. a reachable ``.git/`` directory or ``.env`` file).
"""

from __future__ import annotations

from pydantic import BaseModel

from reconmatrix.core.enums import FindingType, Severity


class InterestingFinding(BaseModel):
    finding_type: FindingType
    url: str | None = None
    evidence: str
    note: str | None = None
    source_plugin: str
    # Evidence-derived overrides, all optional so existing producers are unchanged:
    # ``severity`` replaces the per-type baseline when the plugin judged the actual content
    # (e.g. robots.txt → INFO), ``confidence`` (0-100) is how strongly the evidence supports
    # the claim, and ``status_code`` is the HTTP status the plugin itself observed.
    severity: Severity | None = None
    confidence: int | None = None
    status_code: int | None = None
