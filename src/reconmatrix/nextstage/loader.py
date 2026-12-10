"""Reads a finished ReconMatrix scan's handoff artifacts (``next-stage/`` directory) and
hands downstream scanners a typed, pre-bucketed view of what the recon pass discovered.

ReconMatrix itself writes every file this loader reads — the loader is the *consumer*
side of :mod:`reconmatrix.reporting.recon_export`. It treats everything it reads as
untrusted data: the target buckets were produced server-side with scope enforcement,
but a next-stage scanner still re-validates every URL against the exported scope at
dispatch time (see :class:`ScopeGate`).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from reconmatrix.infrastructure.workspace.workspace import resolve_stage1_root


@dataclass(slots=True)
class ReconScope:
    """The scan's authorised scope, as the handoff recorded it."""

    root_domains: list[str]
    wildcard_domains: list[str]
    excluded_patterns: list[str] = field(default_factory=list)
    enforced: bool = True


@dataclass(slots=True)
class ImportedRecon:
    """Everything a next-stage scanner needs from a finished recon workspace."""

    recon_workspace: Path
    next_stage_dir: Path
    scope: ReconScope
    target: str
    scan_id: str
    # Pre-bucketed target lists ReconMatrix wrote to next-stage/ (one URL per line).
    live_hosts: list[str]
    parameter_urls: list[str]
    sqlmap_targets: list[str]
    dalfox_targets: list[str]
    ssrf_targets: list[str]
    lfi_targets: list[str]
    nuclei_targets: list[str]
    interesting_urls: list[str]
    interesting_hosts: list[str]
    admin_urls: list[str]
    login_urls: list[str]
    api_endpoints: list[str]
    auth_endpoints: list[str]
    upload_urls: list[str]
    download_urls: list[str]
    graphql_endpoints: list[str]
    websocket_urls: list[str]
    commix_targets: list[str]
    ffuf_admin: list[str]
    ffuf_backup: list[str]
    ffuf_upload: list[str]
    # The raw JSON export, kept for scanners that need extra fields (hosts with status,
    # API inventory with methods, parameterised URLs with their actual param names).
    export: dict[str, Any] = field(default_factory=dict)

    def total_candidate_count(self) -> int:
        """Sum of every bucket — a quick sanity metric for the CLI banner."""
        return sum(
            len(getattr(self, name))
            for name in (
                "live_hosts",
                "parameter_urls",
                "sqlmap_targets",
                "dalfox_targets",
                "ssrf_targets",
                "lfi_targets",
                "nuclei_targets",
                "interesting_urls",
                "api_endpoints",
                "graphql_endpoints",
                "upload_urls",
            )
        )


def _read_lines(path: Path) -> list[str]:
    """Return non-blank lines of ``path`` as a de-duped list, in observed order."""
    if not path.is_file():
        return []
    seen: set[str] = set()
    out: list[str] = []
    for raw in path.read_text(errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line in seen:
            continue
        seen.add(line)
        out.append(line)
    return out


def load_recon_workspace(workspace_dir: Path) -> ImportedRecon:
    """Load the recon handoff from a ReconMatrix workspace directory.

    Raises :class:`FileNotFoundError` if the workspace has no ``next-stage/`` folder —
    the recon pass was never finished or the report command never ran.
    """
    workspace_dir = workspace_dir.resolve()
    stage1 = resolve_stage1_root(workspace_dir)
    next_stage = stage1 / "next-stage"
    if not next_stage.is_dir():
        raise FileNotFoundError(
            f"no next-stage/ directory under {stage1} — run "
            "`reconmatrix-01 report <workspace>` first to regenerate the handoff"
        )
    export_path = next_stage / "recon_export.json"
    if not export_path.is_file():
        raise FileNotFoundError(f"missing recon_export.json at {export_path}")

    try:
        export = json.loads(export_path.read_text())
    except json.JSONDecodeError as exc:
        raise ValueError(f"recon_export.json is not valid JSON: {exc}") from exc

    scope_blob = export.get("scope") or {}
    scan_blob = export.get("scan") or {}
    scope = ReconScope(
        root_domains=[str(d) for d in scope_blob.get("root_domains") or []],
        wildcard_domains=[str(d) for d in scope_blob.get("wildcard_domains") or []],
        excluded_patterns=[str(p) for p in scope_blob.get("excluded_patterns") or []],
        enforced=bool(scope_blob.get("enforced", True)),
    )

    return ImportedRecon(
        recon_workspace=workspace_dir,
        next_stage_dir=next_stage,
        scope=scope,
        target=str(scan_blob.get("target") or workspace_dir.name),
        scan_id=str(scan_blob.get("id") or ""),
        live_hosts=_read_lines(next_stage / "live_hosts.txt"),
        parameter_urls=_read_lines(next_stage / "parameter_urls.txt"),
        sqlmap_targets=_read_lines(next_stage / "sqlmap_targets.txt"),
        dalfox_targets=_read_lines(next_stage / "dalfox_targets.txt"),
        ssrf_targets=_read_lines(next_stage / "ssrf_targets.txt"),
        lfi_targets=_read_lines(next_stage / "lfi_targets.txt"),
        nuclei_targets=_read_lines(next_stage / "nuclei_targets.txt"),
        interesting_urls=_read_lines(next_stage / "interesting_urls.txt"),
        interesting_hosts=_read_lines(next_stage / "interesting_hosts.txt"),
        admin_urls=_read_lines(next_stage / "admin_urls.txt"),
        login_urls=_read_lines(next_stage / "login_urls.txt"),
        api_endpoints=_read_lines(next_stage / "api_endpoints.txt"),
        auth_endpoints=_read_lines(next_stage / "auth_endpoints.txt"),
        upload_urls=_read_lines(next_stage / "upload_urls.txt"),
        download_urls=_read_lines(next_stage / "download_urls.txt"),
        graphql_endpoints=_read_lines(next_stage / "graphql.txt"),
        websocket_urls=_read_lines(next_stage / "websocket.txt"),
        commix_targets=_read_lines(next_stage / "commix_targets.txt"),
        ffuf_admin=_read_lines(next_stage / "ffuf_admin.txt"),
        ffuf_backup=_read_lines(next_stage / "ffuf_backup.txt"),
        ffuf_upload=_read_lines(next_stage / "ffuf_upload.txt"),
        export=export,
    )
