"""``reconmatrix plugins list|doctor|enable|disable`` — inspect and manage plugins."""

from __future__ import annotations

import shutil

import typer
from rich.console import Console
from rich.table import Table

from reconmatrix.application.plugins.state import PluginState
from reconmatrix.bootstrap import build_default_registry

app = typer.Typer(help="Inspect and manage registered recon-tool plugins.")
console = Console()


@app.command("list")
def list_plugins() -> None:
    """List every registered plugin (name, version, stage, binary, enabled/disabled)."""
    state = PluginState.load()
    registry = build_default_registry()  # unfiltered — show disabled ones too
    table = Table(title="Registered plugins")
    table.add_column("Plugin")
    table.add_column("Version")
    table.add_column("Stage")
    table.add_column("Requires binary")
    table.add_column("State")
    for stage in registry.stages_in_use():
        for plugin in registry.plugins_for(stage):
            enabled = state.is_enabled(plugin.name)
            state_cell = "[green]enabled[/green]" if enabled else "[red]disabled[/red]"
            table.add_row(
                plugin.name, plugin.version, stage.value, plugin.requires_binary or "-", state_cell
            )
    console.print(table)


@app.command("enable")
def enable_plugin(name: str = typer.Argument(..., help="Plugin name, e.g. cloud-buckets")) -> None:
    """Re-enable a previously disabled plugin (it will run on the next scan)."""
    _set_enabled(name, enabled=True)


@app.command("disable")
def disable_plugin(name: str = typer.Argument(..., help="Plugin name, e.g. cloud-buckets")) -> None:
    """Disable a plugin so it is skipped on future scans (never registered)."""
    _set_enabled(name, enabled=False)


def _set_enabled(name: str, *, enabled: bool) -> None:
    known = {plugin.name for plugin in build_default_registry().all_plugins()}
    if name not in known:
        console.print(f"[red]Unknown plugin:[/red] {name}")
        raise typer.Exit(code=1)
    state = PluginState.load()
    if enabled:
        state.enable(name)
    else:
        state.disable(name)
    state.save()
    verb = "enabled" if enabled else "disabled"
    console.print(f"Plugin [cyan]{name}[/cyan] is now [bold]{verb}[/bold].")


@app.command("doctor")
def doctor() -> None:
    """Check which required external binaries are installed on $PATH. A missing
    binary is not fatal — that plugin is skipped and the rest of the scan proceeds."""
    registry = build_default_registry()
    table = Table(title="Binary availability")
    table.add_column("Plugin")
    table.add_column("Binary")
    table.add_column("Status")
    for plugin in registry.all_plugins():
        if plugin.requires_binary is None:
            table.add_row(plugin.name, "-", "[cyan]n/a (API-based)[/cyan]")
            continue
        found = shutil.which(plugin.requires_binary)
        status = f"[green]found: {found}[/green]" if found else "[red]missing[/red]"
        table.add_row(plugin.name, plugin.requires_binary, status)
    console.print(table)
