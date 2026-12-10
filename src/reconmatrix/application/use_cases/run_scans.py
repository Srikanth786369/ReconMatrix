"""Multi-target orchestration: run every authorized scope entry as its own isolated scan.

Each domain becomes one scan (its own workspace/DB), and all authorized IP/CIDR ranges are
grouped into a single IP scan. One unit failing never discards the others — every unit's
outcome (completed / failed / cancelled, with the error) is reported, and a combined index
is written so the set of scans is discoverable.

A single-domain scan is the common case and still produces exactly one workspace, so this
is a strict superset of the previous single-target behaviour.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from reconmatrix.application.services.scope_parsing import ParsedScope
from reconmatrix.application.use_cases.run_scan import run_scan
from reconmatrix.core.domain.target import Target
from reconmatrix.core.enums import ScanStatus
from reconmatrix.core.events import EventBus
from reconmatrix.infrastructure.config.settings import Settings


@dataclass(slots=True)
class ScanUnit:
    label: str  # workspace/display label
    target: Target


@dataclass(slots=True)
class UnitResult:
    label: str
    scan_id: str | None
    status: ScanStatus | None
    error: str | None = None


def plan_units(parsed: ParsedScope, excluded_patterns: list[str] | None = None) -> list[ScanUnit]:
    """Turn parsed scope into isolated scan units: one per domain, plus one grouping all
    IP/CIDR ranges. Order: domains first (input order), then the IP unit."""
    excluded = excluded_patterns or []
    # Build from the raw entry (``entry.raw``), not the normalized value, so the ``*.``
    # wildcard prefix survives — it decides whether this domain's subdomains are in scope.
    units: list[ScanUnit] = [
        ScanUnit(label=entry.value, target=Target.from_string(entry.raw, excluded))
        for entry in parsed.entries
        if entry.kind == "domain"
    ]
    ip_ranges = parsed.ip_ranges
    if ip_ranges:
        label = ip_ranges[0] if len(ip_ranges) == 1 else f"{ip_ranges[0]}+{len(ip_ranges) - 1}"
        target = Target.from_entries(ip_ranges, excluded)
        units.append(ScanUnit(label=f"ipscope-{label}".replace("/", "_"), target=target))
    return units


async def run_scans(
    parsed: ParsedScope,
    settings: Settings,
    *,
    excluded_patterns: list[str] | None = None,
    disabled_plugins: set[str] | None = None,
    force: bool = False,
    make_event_bus: type[EventBus] = EventBus,
) -> list[UnitResult]:
    """Run each scan unit in turn, isolating failures. Returns one :class:`UnitResult` per
    unit. A combined index is written under the workspace base dir."""
    units = plan_units(parsed, excluded_patterns)
    results: list[UnitResult] = []
    for unit in units:
        event_bus = make_event_bus()
        try:
            scan_id, status = await run_scan(
                unit.target.raw_input,
                settings,
                event_bus,
                force=force,
                excluded_patterns=excluded_patterns,
                disabled_plugins=disabled_plugins,
                prebuilt_target=unit.target,
            )
            results.append(UnitResult(unit.label, scan_id, status))
        except Exception as exc:  # noqa: BLE001 - one unit's failure must not sink the rest
            results.append(UnitResult(unit.label, None, ScanStatus.FAILED, str(exc)))
    write_index(settings, parsed, results)
    return results


def write_index(settings: Settings, parsed: ParsedScope, results: list[UnitResult]) -> None:
    base = settings.workspace_base_dir
    base.mkdir(parents=True, exist_ok=True)
    index = {
        "domains": parsed.domains,
        "ip_ranges": parsed.ip_ranges,
        "invalid_entries": [{"entry": raw, "error": msg} for raw, msg in parsed.errors],
        "scans": [
            {
                "label": r.label,
                "scan_id": r.scan_id,
                "status": r.status.value if r.status else None,
                "error": r.error,
            }
            for r in results
        ],
    }
    (base / "scan_index.json").write_text(json.dumps(index, indent=2, sort_keys=True) + "\n")
