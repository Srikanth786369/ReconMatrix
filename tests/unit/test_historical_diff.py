"""Historical (scan-over-scan) diff: the pure set arithmetic + rendering, plus the
filesystem wiring that finds the previous scan and writes diff.md/diff.json.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from reconmatrix.application.services.historical_diff import (
    build_snapshot,
    diff_snapshots,
    render_diff_markdown,
)
from reconmatrix.core.domain.host import Host
from reconmatrix.core.domain.subdomain import Subdomain
from reconmatrix.core.domain.target import Target
from reconmatrix.infrastructure.persistence.db import create_session_factory
from reconmatrix.infrastructure.persistence.models import ScanRecord
from reconmatrix.infrastructure.persistence.repositories.bundle import RepositoryBundle
from reconmatrix.infrastructure.workspace.workspace import Workspace
from reconmatrix.reporting.generator import ReportGenerator
from reconmatrix.reporting.historical import find_previous_workspace, write_historical_diff


def _data(subdomains: list[str], hosts: list[str]) -> dict:
    return {
        "scan": {"id": "s", "target": "example.com", "started_at": "2026-07-18T00:00:00"},
        "subdomains": [{"name": n} for n in subdomains],
        "hosts": [{"url": u, "is_live": True} for u in hosts],
    }


def test_diff_added_and_removed() -> None:
    previous = build_snapshot(_data(["a.example.com", "b.example.com"], ["https://a.example.com"]))
    current = build_snapshot(_data(["b.example.com", "c.example.com"], ["https://a.example.com"]))

    diff = diff_snapshots(previous, current)
    subs = diff["categories"]["subdomains"]
    assert subs["added"] == ["c.example.com"]
    assert subs["removed"] == ["a.example.com"]
    assert diff["has_changes"] is True
    assert diff["total_added"] == 1
    assert diff["total_removed"] == 1


def test_diff_no_changes() -> None:
    snap = build_snapshot(_data(["a.example.com"], ["https://a.example.com"]))
    diff = diff_snapshots(snap, snap)
    assert diff["has_changes"] is False
    md = render_diff_markdown(diff, {"id": "p"}, {"id": "c", "target": "example.com"})
    assert "No changes since the previous scan" in md


def test_render_markdown_lists_new_items() -> None:
    previous = build_snapshot(_data(["a.example.com"], []))
    current = build_snapshot(_data(["a.example.com", "new.example.com"], []))
    md = render_diff_markdown(
        diff_snapshots(previous, current),
        {"id": "p", "started_at": "t0"},
        {"id": "c", "started_at": "t1", "target": "example.com"},
    )
    assert "## New Subdomains (1)" in md
    assert "- new.example.com" in md


def _make_workspace(
    base: Path, scan_id: str, started_at: datetime, subdomains: list[str], hosts: list[str]
) -> Workspace:
    workspace = Workspace.create(base, "example.com", scan_id)
    session = create_session_factory(workspace.db_path)()
    repos = RepositoryBundle.create(session, scan_id)
    repos.scan.create(scan_id, Target.from_string("example.com"))
    session.get(ScanRecord, scan_id).started_at = started_at  # type: ignore[union-attr]
    for name in subdomains:
        repos.subdomains.upsert(Subdomain(name=name, source_plugins={"test"}))
    for url in hosts:
        repos.hosts.upsert(Host(url=url, is_live=True))
    repos.commit()
    session.close()
    return workspace


def test_find_previous_workspace_picks_earlier_sibling(tmp_path: Path) -> None:
    now = datetime.now(UTC)
    _make_workspace(tmp_path, "prev00000000", now - timedelta(hours=2), ["a.example.com"], [])
    current = _make_workspace(tmp_path, "curr00000000", now, ["a.example.com"], [])

    found = find_previous_workspace(current.root, "example.com", now.isoformat())
    assert found is not None
    assert found.name.startswith("example.com-prev0000")


def test_write_historical_diff_end_to_end(tmp_path: Path) -> None:
    now = datetime.now(UTC)
    _make_workspace(
        tmp_path, "prev00000000", now - timedelta(hours=1), ["a.example.com"], ["https://a.example.com"]
    )
    current = _make_workspace(
        tmp_path,
        "curr00000000",
        now,
        ["a.example.com", "new.example.com"],
        ["https://a.example.com"],
    )

    session = create_session_factory(current.db_path)()
    repos = RepositoryBundle.create(session, "curr00000000")
    current_data = ReportGenerator(current, repos, "curr00000000").collect()
    session.close()

    payload = write_historical_diff(current, current_data)
    assert payload is not None
    assert payload["diff"]["categories"]["subdomains"]["added"] == ["new.example.com"]
    assert (current.next_stage_dir / "diff.md").exists()
    assert (current.reports_dir / "diff.json").exists()
    assert "new.example.com" in (current.next_stage_dir / "diff.md").read_text()


def test_first_scan_has_no_diff(tmp_path: Path) -> None:
    current = _make_workspace(tmp_path, "only00000000", datetime.now(UTC), ["a.example.com"], [])
    session = create_session_factory(current.db_path)()
    repos = RepositoryBundle.create(session, "only00000000")
    current_data = ReportGenerator(current, repos, "only00000000").collect()
    session.close()
    assert write_historical_diff(current, current_data) is None
