"""Workspace directory layout — one per scan. Matches docs/ARCHITECTURE.md's output
structure: a single SQLite DB as source of truth, generated text/json/csv views next to
it, and raw/logs/reports/screenshots subdirectories.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

_UNSAFE_CHARS_RE = re.compile(r"[^a-zA-Z0-9_.-]")

#: Stage-1 (recon) artifacts live under this folder inside the workspace, a sibling of
#: the stage-2 ``ReconMatrix-02-stage/`` tree. Scans produced before this layout wrote
#: straight to the workspace root; :func:`resolve_stage1_root` keeps reading those in place.
STAGE1_DIR_NAME = "ReconMatrix-01-stage"


def _safe_target_name(raw_target: str) -> str:
    cleaned = raw_target.strip().removeprefix("*.")
    return _UNSAFE_CHARS_RE.sub("_", cleaned)


def resolve_stage1_root(workspace_root: Path) -> Path:
    """Return the directory that holds a recon scan's artifacts for ``workspace_root``.

    New scans keep everything under ``ReconMatrix-01-stage/``. Older workspaces wrote the
    database and subdirectories directly to the workspace root, so those are detected and
    read in place — existing output keeps working without migration. A fresh workspace
    (no database anywhere yet) uses the new nested layout.
    """
    nested = workspace_root / STAGE1_DIR_NAME
    if (nested / "reconmatrix.db").exists():
        return nested
    if (workspace_root / "reconmatrix.db").exists():
        return workspace_root
    return nested


@dataclass(slots=True)
class Workspace:
    root: Path

    @classmethod
    def create(cls, base_dir: Path, target: str, scan_id: str) -> Workspace:
        dir_name = f"{_safe_target_name(target)}-{scan_id[:8]}"
        workspace = cls(root=base_dir / dir_name)
        workspace.ensure_layout()
        return workspace

    def ensure_layout(self) -> None:
        for path in (self.raw_dir, self.logs_dir, self.reports_dir, self.screenshots_dir):
            path.mkdir(parents=True, exist_ok=True)

    @property
    def stage_root(self) -> Path:
        """Directory holding this scan's artifacts — ``<root>/ReconMatrix-01-stage`` for
        new scans, the workspace root itself for pre-existing flat-layout workspaces."""
        return resolve_stage1_root(self.root)

    @property
    def db_path(self) -> Path:
        return self.stage_root / "reconmatrix.db"

    @property
    def raw_dir(self) -> Path:
        return self.stage_root / "raw"

    @property
    def logs_dir(self) -> Path:
        return self.stage_root / "logs"

    @property
    def reports_dir(self) -> Path:
        return self.stage_root / "reports"

    @property
    def screenshots_dir(self) -> Path:
        return self.stage_root / "screenshots"

    @property
    def next_stage_dir(self) -> Path:
        """The ``next-stage/`` handoff tree — tool-ready target lists derived from the DB
        (see docs/ARCHITECTURE.md section 14)."""
        return self.stage_root / "next-stage"

    def raw_log_path(self, plugin_name: str) -> Path:
        return self.raw_dir / f"{plugin_name}.log"

    def export_path(self, filename: str) -> Path:
        return self.stage_root / filename

    def next_stage_path(self, filename: str) -> Path:
        return self.next_stage_dir / filename
