"""``reconmatrix resume <target> <scan_id>`` — continue an interrupted scan.

The workspace path is deterministic from ``(workspace_base_dir, target, scan_id)`` (see
``Workspace.create``), so resuming just re-opens the same DB and lets the checkpoint
table skip whatever already finished successfully.
"""

from __future__ import annotations

from typing import Any

import typer

from reconmatrix.cli.commands.scan import execute_scan
from reconmatrix.core.enums import ScanMode
from reconmatrix.infrastructure.config.settings import Settings


def resume(
    target: str = typer.Argument(..., help="The original target string used for the scan."),
    scan_id: str = typer.Argument(..., help="The scan_id printed at the end of the original run."),
    workspace_dir: str = typer.Option(None, "--workspace-dir"),
    mode: ScanMode | None = typer.Option(
        None, "--mode", help="Override the scan mode for the remaining (not-yet-run) plugins."
    ),
) -> None:
    """Resume scan SCAN_ID for TARGET — completed plugins are skipped."""
    overrides: dict[str, Any] = {}
    if workspace_dir:
        overrides["workspace_base_dir"] = workspace_dir
    if mode is not None:
        overrides["scan_mode"] = mode
    settings = Settings(**overrides)
    execute_scan(target, settings, resume_scan_id=scan_id)
