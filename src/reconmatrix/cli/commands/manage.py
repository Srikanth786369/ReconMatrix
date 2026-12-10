"""Workspace-oriented CLI commands: ``report``, ``stats``, ``api``, ``workspace``,
``cache``, and ``update`` — everything that operates on an already-finished scan's
workspace (its SQLite DB is the single source of truth, so these never rescan)."""

from __future__ import annotations

from importlib import metadata
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from reconmatrix.infrastructure.persistence.db import create_session_factory
from reconmatrix.infrastructure.persistence.models import ScanRecord
from reconmatrix.infrastructure.persistence.repositories.bundle import RepositoryBundle
from reconmatrix.infrastructure.workspace.exporters import WorkspaceExporter
from reconmatrix.infrastructure.workspace.workspace import Workspace, resolve_stage1_root
from reconmatrix.reporting import aggregations as agg
from reconmatrix.reporting.generator import ReportGenerator

console = Console()


def _version() -> str:
    try:
        return metadata.version("reconmatrix-recon")
    except metadata.PackageNotFoundError:
        return "0.0.0+dev"


def _open_workspace(workspace_dir: str) -> tuple[Workspace, RepositoryBundle, str]:
    workspace = Workspace(root=Path(workspace_dir))
    if not workspace.db_path.exists():
        console.print(f"[red]No scan database found at[/red] {workspace.db_path}")
        raise typer.Exit(code=1)
    session = create_session_factory(workspace.db_path)()
    record = session.query(ScanRecord).first()
    if record is None:
        console.print("[red]Workspace database has no scan record.[/red]")
        raise typer.Exit(code=1)
    return workspace, RepositoryBundle.create(session, record.id), record.id


def report(
    workspace_dir: str = typer.Argument(
        ..., help="A scan workspace directory (contains reconmatrix.db)."
    ),
) -> None:
    """Regenerate every report format (HTML/JSON/CSV/MD/XML/PDF) and the DB-derived
    workspace views (incl. the ``next-stage/`` handoff tree) from a finished scan's
    database — no rescanning. Useful after upgrading ReconMatrix's report/export engine."""
    workspace, repos, scan_id = _open_workspace(workspace_dir)
    WorkspaceExporter(workspace, repos).export_all()
    ReportGenerator(workspace, repos, scan_id).generate_all()
    console.print(f"[green]Reports + workspace exports regenerated[/green] in {workspace.root}")


def diff(
    previous_dir: str = typer.Argument(..., help="The earlier scan workspace directory."),
    current_dir: str = typer.Argument(..., help="The later scan workspace directory."),
) -> None:
    """Compare two finished scans of the same target (new/removed assets, JS, APIs, admin
    pages, secrets). Writes ``diff.md`` into the later scan's ``next-stage/`` and prints a
    summary. Recon monitoring — no rescanning."""
    from reconmatrix.application.services.historical_diff import (
        CATEGORIES,
        build_snapshot,
        diff_snapshots,
        render_diff_markdown,
    )

    prev_ws, prev_repos, prev_id = _open_workspace(previous_dir)
    curr_ws, curr_repos, curr_id = _open_workspace(current_dir)
    prev_data = ReportGenerator(prev_ws, prev_repos, prev_id).collect()
    curr_data = ReportGenerator(curr_ws, curr_repos, curr_id).collect()

    result = diff_snapshots(build_snapshot(prev_data), build_snapshot(curr_data))
    prev_meta = {"id": prev_id, "started_at": (prev_data.get("scan") or {}).get("started_at"),
                 "target": (prev_data.get("scan") or {}).get("target")}
    curr_meta = {"id": curr_id, "started_at": (curr_data.get("scan") or {}).get("started_at"),
                 "target": (curr_data.get("scan") or {}).get("target")}

    curr_ws.next_stage_dir.mkdir(parents=True, exist_ok=True)
    curr_ws.next_stage_path("diff.md").write_text(
        render_diff_markdown(result, prev_meta, curr_meta)
    )

    table = Table(title="Historical Diff", show_lines=False)
    table.add_column("Category")
    table.add_column("New", justify="right", style="green")
    table.add_column("Removed", justify="right", style="red")
    for attribute, label in CATEGORIES:
        entry = result["categories"][attribute]
        table.add_row(label, f"+{entry['added_count']}", f"-{entry['removed_count']}")
    console.print(table)
    console.print(f"[green]diff.md written[/green] to {curr_ws.next_stage_dir}")


def stats(
    workspace_dir: str = typer.Argument(..., help="A scan workspace directory."),
) -> None:
    """Print a finished scan's headline statistics, read straight from its database."""
    workspace, repos, scan_id = _open_workspace(workspace_dir)
    data = ReportGenerator(workspace, repos, scan_id).collect()
    scan = data.get("scan") or {}
    console.print(
        f"[bold]{scan.get('target')}[/bold]  "
        f"scan_id=[cyan]{scan.get('id')}[/cyan]  status={scan.get('status')}"
    )
    table = Table(title="Scan statistics")
    table.add_column("Metric")
    table.add_column("Count", justify="right")
    for key, value in (data.get("stats") or {}).items():
        table.add_row(key.replace("_", " "), str(value))
    console.print(table)


def api(
    workspace_dir: str = typer.Argument(..., help="A scan workspace directory."),
) -> None:
    """Print the consolidated API inventory (REST/GraphQL/Swagger/SOAP) for a finished scan."""
    workspace, repos, scan_id = _open_workspace(workspace_dir)
    data = ReportGenerator(workspace, repos, scan_id).collect()
    inventory = agg.api_inventory(
        data.get("classified_urls") or {},
        data.get("javascript_endpoints") or [],
        data.get("urls") or [],
    )
    if not inventory:
        console.print("[yellow]No API endpoints discovered.[/yellow]")
        return
    table = Table(title=f"API inventory ({len(inventory)})")
    table.add_column("Method")
    table.add_column("Type")
    table.add_column("Endpoint")
    table.add_column("Auth")
    table.add_column("Conf", justify="right")
    for row in inventory[:200]:
        table.add_row(
            str(row["method"]), str(row["type"]), str(row["endpoint"]),
            str(row["auth"]), str(row["confidence"]),
        )
    console.print(table)


def update() -> None:
    """Show the installed version and how to upgrade."""
    console.print(f"ReconMatrix Recon [bold]{_version()}[/bold]")
    console.print("[dim]Upgrade with:[/dim] pip install --upgrade reconmatrix-recon")


# --- workspace sub-app ----------------------------------------------------------------
workspace_app = typer.Typer(help="Inspect scan workspaces.")


@workspace_app.command("list")
def workspace_list(
    output_dir: str = typer.Option(
        "./reconmatrix-output", "--output-dir", help="Base directory holding scan workspaces."
    ),
) -> None:
    """List scan workspaces under the output directory (target, status, database size)."""
    base = Path(output_dir)
    if not base.is_dir():
        console.print(f"[yellow]No output directory at[/yellow] {base}")
        return
    table = Table(title=f"Workspaces in {base}")
    table.add_column("Workspace")
    table.add_column("Target")
    table.add_column("Status")
    table.add_column("Started")
    found = False
    for child in sorted(base.iterdir()):
        if not child.is_dir():
            continue
        db = resolve_stage1_root(child) / "reconmatrix.db"
        if not db.exists():
            continue
        found = True
        session = create_session_factory(db)()
        record = session.query(ScanRecord).first()
        session.close()
        if record is None:
            table.add_row(child.name, "-", "-", "-")
            continue
        started = record.started_at.isoformat(timespec="seconds") if record.started_at else "-"
        table.add_row(child.name, record.target, record.status, started)
    if not found:
        console.print(f"[yellow]No scan workspaces found under[/yellow] {base}")
        return
    console.print(table)


# --- cache sub-app --------------------------------------------------------------------
cache_app = typer.Typer(help="Inspect and clear cached raw scan artifacts.")


def _dir_size(path: Path) -> int:
    return sum(f.stat().st_size for f in path.rglob("*") if f.is_file())


@cache_app.command("info")
def cache_info(
    output_dir: str = typer.Option(
        "./reconmatrix-output", "--output-dir", help="Base directory holding scan workspaces."
    ),
) -> None:
    """Show the on-disk size of each workspace's raw-artifact cache (the ``raw/`` logs)."""
    base = Path(output_dir)
    if not base.is_dir():
        console.print(f"[yellow]No output directory at[/yellow] {base}")
        return
    table = Table(title="Raw artifact cache")
    table.add_column("Workspace")
    table.add_column("Raw size", justify="right")
    total = 0
    for child in sorted(base.iterdir()):
        if not child.is_dir():
            continue
        raw = resolve_stage1_root(child) / "raw"
        if not raw.is_dir():
            continue
        size = _dir_size(raw)
        total += size
        table.add_row(child.name, f"{size / 1024:.1f} KB")
    console.print(table)
    console.print(f"[dim]Total raw cache:[/dim] {total / 1024 / 1024:.2f} MB")


@cache_app.command("clear")
def cache_clear(
    workspace_dir: str = typer.Argument(..., help="A scan workspace directory to prune."),
) -> None:
    """Delete a workspace's raw ``.log`` artifacts to reclaim space (the SQLite DB and
    generated reports are kept — nothing that can't be regenerated is removed)."""
    raw = resolve_stage1_root(Path(workspace_dir)) / "raw"
    if not raw.is_dir():
        console.print(f"[yellow]No raw cache at[/yellow] {raw}")
        return
    removed = 0
    for log in raw.glob("*"):
        if log.is_file():
            log.unlink()
            removed += 1
    console.print(f"[green]Cleared[/green] {removed} raw artifact(s) from {raw}")
