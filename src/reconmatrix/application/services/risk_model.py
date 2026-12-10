"""Risk model — the single source of truth for how much analyst attention each recon
exposure deserves.

Severity here is a *triage band* (``Severity``): the potential impact **if** the exposure
is real and reachable, so the report can lead with risk instead of raw data volume. It is
never a confirmed vulnerability verdict — ReconMatrix is recon-only and never validates or
exploits anything it surfaces. A public ``.env`` is CRITICAL because such files routinely
leak live credentials; an admin panel is MEDIUM because it is attack surface that still
needs an auth bypass; a login page is INFO because it is an entry point to note, not a
finding.

Pure functions only, so both the plugins that create findings and the report-time
aggregations read the *same* severity for a given exposure and can never disagree.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from reconmatrix.core.enums import FindingType, Severity

# Ordering, highest urgency first. Drives sorting and rollup weighting.
SEVERITY_ORDER: tuple[Severity, ...] = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
)

_SEVERITY_RANK: dict[Severity, int] = {
    sev: rank for rank, sev in enumerate(reversed(SEVERITY_ORDER))
}

# Weight each severity contributes to the 0-100 risk score. Critical dominates so a single
# credential leak can't be diluted to "low risk" by thousands of informational rows.
_SEVERITY_WEIGHT: dict[Severity, int] = {
    Severity.CRITICAL: 40,
    Severity.HIGH: 18,
    Severity.MEDIUM: 6,
    Severity.LOW: 2,
    Severity.INFO: 0,
}

# Baseline severity per interesting-finding type. See module docstring for the rationale:
# these rank *potential* impact of the exposure, not a confirmed vulnerability.
FINDING_SEVERITY: dict[FindingType, Severity] = {
    FindingType.ENV_EXPOSURE: Severity.CRITICAL,
    FindingType.GIT_EXPOSURE: Severity.HIGH,
    FindingType.BACKUP_FILE: Severity.HIGH,
    FindingType.CONFIG_EXPOSURE: Severity.HIGH,
    FindingType.DATABASE_CONSOLE: Severity.HIGH,
    FindingType.DOCKER_KUBERNETES: Severity.HIGH,
    FindingType.CLOUD_STORAGE_BUCKET: Severity.HIGH,
    FindingType.PHPINFO_EXPOSURE: Severity.MEDIUM,
    FindingType.DEVOPS_TOOL: Severity.MEDIUM,
    FindingType.ADMIN_PANEL: Severity.MEDIUM,
    FindingType.SENSITIVE_FILE: Severity.MEDIUM,
    FindingType.HIDDEN_FILE: Severity.LOW,
    FindingType.INTERESTING_EXTENSION: Severity.LOW,
    FindingType.API_DOCS: Severity.LOW,
    FindingType.OAUTH_SSO: Severity.LOW,
    FindingType.WEBHOOK_ENDPOINT: Severity.LOW,
    FindingType.STATUS_PAGE: Severity.LOW,
    FindingType.LOGIN_PAGE: Severity.INFO,
}

# Any interesting-finding type not in the table above defaults here (a discovered artifact
# worth listing but not urgent).
_DEFAULT_FINDING_SEVERITY = Severity.LOW

# The dedicated secret table already carries a severity string per rule; normalize it.
_SECRET_SEVERITY: dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}

# A dangling CNAME pointing at an unclaimed third-party service is a strong, high-impact
# lead (full subdomain control if confirmed).
TAKEOVER_SEVERITY = Severity.HIGH


def severity_rank(severity: Severity | str) -> int:
    """Numeric rank for sorting/weighting (CRITICAL highest). Unknown → INFO rank (0)."""
    try:
        return _SEVERITY_RANK[Severity(severity)]
    except ValueError:
        return 0


def severity_weight(severity: Severity | str) -> int:
    """Score contribution of one exposure at this severity. Unknown → 0."""
    try:
        return _SEVERITY_WEIGHT[Severity(severity)]
    except ValueError:
        return 0


def severity_for_finding(finding_type: FindingType | str) -> Severity:
    """Triage severity for an interesting-finding type. Unknown types → LOW."""
    try:
        return FINDING_SEVERITY.get(FindingType(finding_type), _DEFAULT_FINDING_SEVERITY)
    except ValueError:
        return _DEFAULT_FINDING_SEVERITY


def finding_severity(finding: Mapping[str, Any]) -> Severity:
    """Severity of one finding *record*. A severity the producing plugin recorded from the
    validated content wins (``robots.txt`` found by the sensitive-files probe is INFO even
    though its type, ``sensitive_file``, defaults to MEDIUM); otherwise the per-type
    baseline applies. Every report path reads severity through here so the findings table,
    risk score, and recommendations can never disagree."""
    recorded = finding.get("severity")
    if recorded:
        try:
            return Severity(str(recorded).strip().lower())
        except ValueError:
            pass
    return severity_for_finding(str(finding.get("finding_type") or ""))


def severity_for_secret(severity: str | None) -> Severity:
    """Normalize a secret-table severity string to the shared ``Severity`` enum."""
    return _SECRET_SEVERITY.get((severity or "medium").strip().lower(), Severity.MEDIUM)
