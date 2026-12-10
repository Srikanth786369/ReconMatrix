"""Wires the pure scan-over-scan diff (``application/services/historical_diff.py``) to the
filesystem: finds the previous scan of the same target, collects both scans' data, and
writes ``next-stage/diff.md`` + ``reports/diff.json``.

Scans live in sibling workspace directories (``<target>-<id8>/``), each with its own
SQLite DB — so "the previous scan" is the most recent sibling for the same target whose
start time is strictly before the current one.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from reconmatrix.application.services.historical_diff import (
    build_snapshot,
    diff_snapshots,
    render_diff_markdown,
)
from reconmatrix.infrastructure.persistence.db import create_session_factory
from reconmatrix.infrastructure.persistence.models import ScanRecord
from reconmatrix.infrastructure.persistence.repositories.bundle import RepositoryBundle
from reconmatrix.infrastructure.workspace.workspace import (
    Workspace,
    _safe_target_name,
    resolve_stage1_root,
)


def _scan_identity(db_path: Path) -> tuple[str, str] | None:
    """(scan_id, started_at_iso) for a workspace DB, or None if it has no scan record."""
    session = create_session_factory(db_path)()
    try:
        record = session.query(ScanRecord).first()
        if record is None:
            return None
        return record.id, record.started_at.isoformat() if record.started_at else ""
    finally:
        session.close()


def find_previous_workspace(
    current_root: Path, target: str, current_started_at: str | None
) -> Path | None:
    """The most recent sibling workspace for ``target`` whose scan started strictly before
    the current one, or None if this is the first scan of the target."""
    base = current_root.parent
    if not base.is_dir():
        return None
    prefix = _safe_target_name(target) + "-"
    best: tuple[str, Path] | None = None
    for entry in base.iterdir():
        if not entry.is_dir() or entry == current_root or not entry.name.startswith(prefix):
            continue
        entry_db = resolve_stage1_root(entry) / "reconmatrix.db"
        if not entry_db.exists():
            continue
        identity = _scan_identity(entry_db)
        if identity is None:
            continue
        _scan_id, started = identity
        if current_started_at and started and started >= current_started_at:
            continue  # not strictly before the current scan
        if best is None or started > best[0]:
            best = (started, entry)
    return best[1] if best else None


def write_historical_diff(
    workspace: Workspace, current_data: dict[str, Any]
) -> dict[str, Any] | None:
    """Diff the current scan against the previous scan of the same target and write
    ``next-stage/diff.md`` + ``reports/diff.json``. Returns the diff payload, or None when
    there is no earlier scan to compare against."""
    scan = current_data.get("scan") or {}
    target = scan.get("target")
    if not target:
        return None

    previous_root = find_previous_workspace(workspace.root, target, scan.get("started_at"))
    if previous_root is None:
        return None
    previous_ws = Workspace(root=previous_root)
    identity = _scan_identity(previous_ws.db_path)
    if identity is None:
        return None
    previous_id, previous_started = identity

    # Lazy import: the generator imports this module, so importing it at top would cycle.
    from reconmatrix.reporting.generator import ReportGenerator

    session = create_session_factory(previous_ws.db_path)()
    try:
        previous_repos = RepositoryBundle.create(session, previous_id)
        previous_data = ReportGenerator(previous_ws, previous_repos, previous_id).collect()
    finally:
        session.close()

    diff = diff_snapshots(build_snapshot(previous_data), build_snapshot(current_data))
    previous_meta = {"id": previous_id, "started_at": previous_started, "target": target}
    current_meta = {"id": scan.get("id"), "started_at": scan.get("started_at"), "target": target}

    workspace.next_stage_dir.mkdir(parents=True, exist_ok=True)
    workspace.next_stage_path("diff.md").write_text(
        render_diff_markdown(diff, previous_meta, current_meta)
    )
    payload = {"previous": previous_meta, "current": current_meta, "diff": diff}
    (workspace.reports_dir / "diff.json").write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n"
    )
    return payload
