"""Vulnerability finding domain model + severity helpers."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


# Rank for sorting + comparison. Higher = more severe.
SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class Validation(StrEnum):
    """Mirrors the recon side's finding-validation split: a confirmed PoC vs a
    heuristic match that still needs a human eye."""

    CONFIRMED = "confirmed"
    CANDIDATE = "candidate"


@dataclass(slots=True)
class VulnFinding:
    """A single vulnerability finding from a next-stage scanner."""

    scanner: str
    finding_type: str
    severity: Severity
    url: str | None = None
    host: str | None = None
    parameter: str | None = None
    title: str = ""
    description: str = ""
    evidence: str = ""
    cve: str | None = None
    cwe: str | None = None
    cvss: float | None = None
    validation: Validation = Validation.CANDIDATE
    extra: dict[str, Any] = field(default_factory=dict)
    discovered_at: str = field(
        default_factory=lambda: datetime.now(UTC).isoformat(timespec="seconds")
    )

    def to_dict(self) -> dict[str, Any]:
        row = asdict(self)
        row["severity"] = str(self.severity)
        row["validation"] = str(self.validation)
        return row


def parse_severity(value: str | None) -> Severity:
    """Tolerant parser for strings coming from nuclei/sqlmap/dalfox outputs."""
    if not value:
        return Severity.INFO
    low = value.strip().lower()
    mapping = {
        "info": Severity.INFO,
        "informational": Severity.INFO,
        "unknown": Severity.INFO,
        "low": Severity.LOW,
        "medium": Severity.MEDIUM,
        "med": Severity.MEDIUM,
        "moderate": Severity.MEDIUM,
        "high": Severity.HIGH,
        "critical": Severity.CRITICAL,
        "crit": Severity.CRITICAL,
    }
    return mapping.get(low, Severity.INFO)
