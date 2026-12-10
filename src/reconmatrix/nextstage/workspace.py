"""Next-stage workspace: where vulnerability-scan artifacts live.

Lives *inside* the finished recon workspace at ``<workspace>/ReconMatrix-02-stage/``
so the recon handoff and the vuln-scan output are siblings under one folder, and so
``raw/<plugin>.log`` paths render in the per-tool HTML viewer for free.

The folder name is stable (no random id per run); a new scan on the same workspace
creates a timestamped sub-run ``runs/YYYYMMDD-HHMMSS/`` beneath it, and the top-level
``latest`` symlink points at the newest complete run. Keeps one obvious place to look
whether you've scanned once or twenty times.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

STAGE_DIR_NAME = "ReconMatrix-02-stage"
# Legacy folder name kept for discovery when loading an older run from disk.
_LEGACY_DIR_NAME = "nextstage"


@dataclass(slots=True)
class NextStageWorkspace:
    root: Path

    @classmethod
    def create(cls, recon_workspace: Path, run_id: str | None = None) -> NextStageWorkspace:
        """Create a new vuln-scan workspace under ``<recon>/ReconMatrix-02-stage/runs/<id>/``
        and point the stage's ``latest`` symlink at it.
        """
        rid = run_id or datetime.now().strftime("%Y%m%d-%H%M%S")
        stage_root = recon_workspace / STAGE_DIR_NAME
        root = stage_root / "runs" / rid
        ws = cls(root=root)
        ws.ensure_layout()
        # Point <stage>/latest → runs/<id> so the HTML/JSON always have a stable path.
        latest = stage_root / "latest"
        try:
            if latest.is_symlink() or latest.exists():
                latest.unlink()
            latest.symlink_to(root.relative_to(stage_root))
        except OSError:
            pass  # non-fatal on filesystems without symlink support (Windows w/o perms)
        return ws

    @classmethod
    def find_latest(cls, recon_workspace: Path) -> NextStageWorkspace | None:
        """Return the newest vuln-scan run under a recon workspace, or ``None``."""
        for candidate_dir in (recon_workspace / STAGE_DIR_NAME, recon_workspace / _LEGACY_DIR_NAME):
            if not candidate_dir.is_dir():
                continue
            # Prefer the ``latest`` symlink when it resolves; otherwise newest mtime.
            latest = candidate_dir / "latest"
            if latest.is_dir():
                return cls(root=latest.resolve())
            runs_dir = candidate_dir / "runs"
            if runs_dir.is_dir():
                children = sorted(
                    [p for p in runs_dir.iterdir() if (p / "nextstage.db").is_file()],
                    key=lambda p: p.stat().st_mtime,
                    reverse=True,
                )
                if children:
                    return cls(root=children[0])
            # Legacy flat layout: nextstage/<id>/
            flat_children = sorted(
                [p for p in candidate_dir.iterdir()
                 if p.is_dir() and (p / "nextstage.db").is_file()],
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )
            if flat_children:
                return cls(root=flat_children[0])
        return None

    def ensure_layout(self) -> None:
        for path in (self.raw_dir, self.logs_dir, self.reports_dir):
            path.mkdir(parents=True, exist_ok=True)

    @property
    def raw_dir(self) -> Path:
        return self.root / "raw"

    @property
    def logs_dir(self) -> Path:
        return self.root / "logs"

    @property
    def reports_dir(self) -> Path:
        return self.root / "reports"

    @property
    def db_path(self) -> Path:
        return self.root / "nextstage.db"

    def raw_log_path(self, plugin_name: str) -> Path:
        return self.raw_dir / f"{plugin_name}.log"
