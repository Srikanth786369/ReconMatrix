"""Scan-over-scan comparison (docs/ARCHITECTURE.md section 11).

Turns ReconMatrix from a one-shot scanner into a monitoring platform: given the collected
data of two scans of the same target, it reports what appeared, what disappeared, and the
new high-signal assets (subdomains, live hosts, JS, APIs, admin pages, secrets, findings).

Pure and stateless — a :class:`ScanSnapshot` is just the identity sets of one scan, and the
diff is set arithmetic over them, so it is trivially testable and never touches the DB or
the filesystem itself (the reporting layer feeds it collected data and writes the output).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

# js-endpoint categories that represent an API surface (mirrors the report's API inventory).
_API_JS_CATEGORIES = frozenset({"rest_api", "graphql", "swagger", "fetch_call", "axios_call"})
_API_URL_CATEGORIES = ("api", "rest", "graphql", "swagger")

# Ordered (category attribute, human label) pairs the diff and its rendering iterate over.
CATEGORIES: tuple[tuple[str, str], ...] = (
    ("subdomains", "Subdomains"),
    ("live_hosts", "Live hosts"),
    ("technologies", "Technologies"),
    ("open_ports", "Open ports"),
    ("urls", "URLs"),
    ("js_files", "JavaScript files"),
    ("api_endpoints", "API endpoints"),
    ("admin_urls", "Admin pages"),
    ("secrets", "Secrets"),
    ("findings", "Findings"),
    ("cloud_assets", "Cloud assets"),
)


@dataclass(frozen=True, slots=True)
class ScanSnapshot:
    """The identity sets of one scan — everything the diff compares between two scans."""

    subdomains: frozenset[str]
    live_hosts: frozenset[str]
    technologies: frozenset[str]
    open_ports: frozenset[str]
    urls: frozenset[str]
    js_files: frozenset[str]
    api_endpoints: frozenset[str]
    admin_urls: frozenset[str]
    secrets: frozenset[str]
    findings: frozenset[str]
    cloud_assets: frozenset[str]


def _strs(values: Sequence[Any]) -> frozenset[str]:
    return frozenset(str(v) for v in values if v)


def build_snapshot(data: Mapping[str, Any]) -> ScanSnapshot:
    """Build a :class:`ScanSnapshot` from a scan's collected ``data`` dict (the same
    structure ``ReportGenerator.collect()`` returns)."""
    classified: Mapping[str, Sequence[Any]] = data.get("classified_urls") or {}

    api_endpoints: set[str] = set()
    for category in _API_URL_CATEGORIES:
        api_endpoints |= {str(u) for u in classified.get(category, ())}
    for endpoint in data.get("javascript_endpoints") or []:
        if endpoint.get("category") in _API_JS_CATEGORIES and endpoint.get("endpoint"):
            api_endpoints.add(str(endpoint.get("endpoint")))

    cloud_assets = {
        f"{a.get('provider')}:{a.get('asset_type')}:{a.get('identifier')}"
        for a in data.get("cloud_assets") or []
        if a.get("identifier")
    }

    return ScanSnapshot(
        subdomains=_strs([s.get("name") for s in data.get("subdomains") or []]),
        live_hosts=_strs(
            [h.get("url") for h in (data.get("hosts") or []) if h.get("is_live", True)]
        ),
        technologies=_strs([t.get("name") for t in data.get("technologies") or []]),
        open_ports=_strs(
            [f"{p.get('ip_address')}:{p.get('port_number')}" for p in data.get("ports") or []]
        ),
        urls=_strs([u.get("normalized_url") for u in data.get("urls") or []]),
        js_files=_strs(data.get("javascript_files") or []),
        api_endpoints=frozenset(api_endpoints),
        admin_urls=_strs(list(classified.get("admin", ()))),
        secrets=_strs(
            [f"{s.get('secret_type')}:{s.get('value_hash')}" for s in data.get("secrets") or []]
        ),
        findings=_strs(
            [f"{f.get('finding_type')}|{f.get('evidence')}" for f in data.get("findings") or []]
        ),
        cloud_assets=frozenset(cloud_assets),
    )


def _delta(previous: frozenset[str], current: frozenset[str]) -> dict[str, Any]:
    added = sorted(current - previous)
    removed = sorted(previous - current)
    return {
        "added": added,
        "removed": removed,
        "added_count": len(added),
        "removed_count": len(removed),
        "current_count": len(current),
    }


def diff_snapshots(previous: ScanSnapshot, current: ScanSnapshot) -> dict[str, Any]:
    """Per-category added/removed sets between two snapshots, plus roll-up totals."""
    categories: dict[str, Any] = {}
    for attribute, _label in CATEGORIES:
        categories[attribute] = _delta(getattr(previous, attribute), getattr(current, attribute))

    total_added = sum(categories[a]["added_count"] for a, _ in CATEGORIES)
    total_removed = sum(categories[a]["removed_count"] for a, _ in CATEGORIES)
    return {
        "categories": categories,
        "total_added": total_added,
        "total_removed": total_removed,
        "has_changes": bool(total_added or total_removed),
    }


def render_diff_markdown(
    diff: Mapping[str, Any],
    previous_meta: Mapping[str, Any],
    current_meta: Mapping[str, Any],
    *,
    max_items: int = 100,
) -> str:
    """Render a diff into a human-readable ``diff.md`` (summary table + new/removed lists)."""
    categories = diff.get("categories") or {}
    target = current_meta.get("target") or "unknown"
    lines = [
        f"# ReconMatrix Historical Diff — {target}",
        "",
        f"Comparing `{previous_meta.get('id', 'n/a')}` "
        f"({previous_meta.get('started_at', 'n/a')}) → "
        f"`{current_meta.get('id', 'n/a')}` ({current_meta.get('started_at', 'n/a')})",
        "",
        "## Summary",
        "",
        "| Category | New | Removed | Current |",
        "|---|---|---|---|",
    ]
    for attribute, label in CATEGORIES:
        entry = categories.get(attribute) or {}
        lines.append(
            f"| {label} | +{entry.get('added_count', 0)} | "
            f"-{entry.get('removed_count', 0)} | {entry.get('current_count', 0)} |"
        )

    if not diff.get("has_changes"):
        lines += ["", "_No changes since the previous scan._"]
        return "\n".join(lines) + "\n"

    for attribute, label in CATEGORIES:
        entry = categories.get(attribute) or {}
        for kind in ("added", "removed"):
            items = entry.get(kind) or []
            if not items:
                continue
            heading = "New" if kind == "added" else "Removed"
            lines += ["", f"## {heading} {label} ({len(items)})"]
            for item in items[:max_items]:
                lines.append(f"- {item}")
            if len(items) > max_items:
                lines.append(f"- … (+{len(items) - max_items} more)")

    return "\n".join(lines) + "\n"
