"""Workspace resolver — turn a user-supplied name into an actual recon workspace path.

Accepts three shapes and tries each in order:

1. An existing path on disk (``./reconmatrix-output/example.com-abc123`` or an absolute
   path). Used as-is.
2. A bare workspace basename (``example.com-abc123``). Searched under the default
   output directories.
3. A domain / wildcard (``example.com`` or ``*.example.com``). Pattern-matched under
   the output directories; if more than one hit, the caller asks the user to pick.

The resolver consults the user's ``~/.reconmatrix/preferences.toml`` for a configured
output root and falls back to ``./reconmatrix-output`` and ``reconmatrix-output`` under
the current directory.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from reconmatrix.infrastructure.workspace.workspace import resolve_stage1_root

DEFAULT_OUTPUT_DIR_NAMES = ("reconmatrix-output",)


@dataclass(slots=True)
class WorkspaceMatch:
    """A workspace that matched the user's query."""

    path: Path
    name: str
    status: str = "unknown"   # read from reconmatrix.db if we can afford it
    target: str = ""


class WorkspaceNotFoundError(Exception):
    pass


def _candidate_roots(cwd: Path) -> list[Path]:
    """Directories to search when the user types just a workspace name / domain."""
    roots: list[Path] = []
    # Current directory first — common case: user cd'd into the project folder.
    for name in DEFAULT_OUTPUT_DIR_NAMES:
        p = cwd / name
        if p.is_dir():
            roots.append(p)
    # Also search from the parent (useful when user runs from inside the project repo).
    for name in DEFAULT_OUTPUT_DIR_NAMES:
        p = cwd.parent / name
        if p.is_dir() and p not in roots:
            roots.append(p)
    return roots


def _looks_like_path(query: str) -> bool:
    """True if ``query`` should be treated as an explicit filesystem path."""
    return "/" in query or query.startswith(".") or query.startswith("~")


def _safe_sanitise(domain: str) -> str:
    """Mirror ``Workspace._safe_target_name`` so queries match workspace folder names."""
    cleaned = domain.strip().removeprefix("*.")
    return re.sub(r"[^a-zA-Z0-9_.-]", "_", cleaned)


def resolve_workspace(query: str, cwd: Path | None = None) -> list[WorkspaceMatch]:
    """Return every workspace that matches ``query``. Caller decides what to do when
    the list has more than one entry (prompt the user, pick the latest, etc.).

    Raises :class:`WorkspaceNotFoundError` when nothing matches — the caller surfaces this
    with a specific error message instead of a confusing default.
    """
    cwd = (cwd or Path.cwd()).resolve()
    query_str = query.strip()
    if not query_str:
        raise WorkspaceNotFoundError("workspace name/domain is required")

    # Form 1: an explicit path.
    if _looks_like_path(query_str):
        path = Path(query_str).expanduser().resolve()
        if path.is_dir():
            return [_describe(path)]
        raise WorkspaceNotFoundError(f"{path} is not a directory")

    roots = _candidate_roots(cwd)
    if not roots:
        raise WorkspaceNotFoundError(
            "no reconmatrix-output/ folder found in current directory or its parent — "
            "cd into a project dir, or pass an absolute workspace path"
        )

    # Form 2: a bare workspace basename hit (e.g. example.com-abc123). Exact dir name.
    exact: list[WorkspaceMatch] = []
    for root in roots:
        candidate = root / query_str
        if candidate.is_dir() and _is_workspace(candidate):
            exact.append(_describe(candidate))
    if exact:
        return exact

    # Form 3: match by target / domain prefix. A workspace is named
    # ``<sanitised-target>-<scan-id-prefix>``, so we look for a directory whose
    # basename starts with ``<sanitised-target>-``. Also accept the raw query as a
    # fallback so unusual inputs still have a chance.
    sanitised = _safe_sanitise(query_str)
    prefixes = {sanitised + "-", query_str + "-"}
    matches: list[WorkspaceMatch] = []
    for root in roots:
        for child in sorted(root.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
            if not child.is_dir() or not _is_workspace(child):
                continue
            if any(child.name.startswith(p) for p in prefixes):
                matches.append(_describe(child))
    if matches:
        return matches
    raise WorkspaceNotFoundError(
        f"no recon workspace matches {query_str!r} under {', '.join(str(r) for r in roots)}"
    )


def _is_workspace(path: Path) -> bool:
    """Heuristic: a workspace directory holds ``reconmatrix.db`` — either under the
    ``ReconMatrix-01-stage/`` layout or, for older scans, at the workspace root."""
    return (resolve_stage1_root(path) / "reconmatrix.db").is_file()


def _describe(path: Path) -> WorkspaceMatch:
    """Build a minimal description of a workspace without loading the full ORM."""
    target = ""
    status = "unknown"
    try:
        # Infer target from the directory name: ``<target>-<8-char hex>``.
        name = path.name
        m = re.match(r"^(.+)-[0-9a-f]{6,}$", name)
        if m:
            target = m.group(1).replace("_", ".")
        # Try reading a cached status from reports/report.json when present — cheap.
        report_json = resolve_stage1_root(path) / "reports" / "report.json"
        if report_json.is_file():
            import json

            try:
                data = json.loads(report_json.read_text())
                scan = data.get("scan") or {}
                target = str(scan.get("target") or target)
                status = str(scan.get("status") or status)
            except (json.JSONDecodeError, OSError):
                pass
    except OSError:
        pass
    return WorkspaceMatch(path=path, name=path.name, status=status, target=target)
