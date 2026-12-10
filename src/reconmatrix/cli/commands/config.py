"""Shared ``config`` command group — managed preferences and the resolved runtime config.

Registered identically under both ``reconmatrix-01`` and ``reconmatrix-02`` so the same
commands work from either stage. Everything here reads and writes the single shared
preferences file ``~/.reconmatrix/preferences.toml`` (both the ``[recon]`` and
``[nextstage]`` sections), which both stages already consult at runtime — so a value set
from one stage takes effect in the other.

Commands:
  show   print the current preferences (both sections)
  set    set one preference key, e.g. ``recon.profile=deep`` or ``nextstage.aggressive=true``
  init   write the built-in defaults to the preferences file
  env    print the fully layered runtime Settings (defaults -> config.toml -> env vars)
"""

from __future__ import annotations

import json
from typing import Any

import typer
from rich.console import Console

from reconmatrix import preferences as prefs_module
from reconmatrix.infrastructure.config.settings import Settings

app = typer.Typer(
    add_completion=False,
    help="Manage shared preferences (~/.reconmatrix/preferences.toml) used by both stages.",
)
console = Console()


@app.command("show")
def show() -> None:
    """Print the current preferences — the ``[recon]`` and ``[nextstage]`` defaults that
    both stages use. These live in ``~/.reconmatrix/preferences.toml``."""
    prefs = prefs_module.load()
    typer.echo(json.dumps(prefs.to_dict(), indent=2))
    typer.echo(f"\n(file: {prefs_module.PREFERENCES_PATH})")


@app.command("set")
def set_(
    assignment: str = typer.Argument(
        ...,
        help="Key assignment like 'recon.profile=deep' or 'nextstage.aggressive=true'.",
    ),
) -> None:
    """Set one preference key (dot-notation). The change applies to both stages, since
    both read the same file — e.g. ``config set recon.profile=deep``."""
    if "=" not in assignment:
        typer.secho("expected <key>=<value>", fg=typer.colors.RED)
        raise typer.Exit(2)
    key, raw_value = assignment.split("=", 1)
    parts = key.strip().split(".")
    if len(parts) != 2 or parts[0] not in ("recon", "nextstage"):
        typer.secho("key must be 'recon.<field>' or 'nextstage.<field>'", fg=typer.colors.RED)
        raise typer.Exit(2)
    section_name, field_name = parts
    prefs = prefs_module.load()
    section = getattr(prefs, section_name)
    if not hasattr(section, field_name):
        typer.secho(f"unknown field {field_name!r} in [{section_name}]", fg=typer.colors.RED)
        raise typer.Exit(2)
    value = _coerce(raw_value.strip(), getattr(section, field_name))
    setattr(section, field_name, value)
    path = prefs_module.save(prefs)
    typer.secho(f"set {section_name}.{field_name} = {value!r} ({path})", fg=typer.colors.GREEN)


@app.command("init")
def init(
    force: bool = typer.Option(False, "--force", help="Overwrite an existing file."),
) -> None:
    """Create ``~/.reconmatrix/preferences.toml`` with the built-in defaults."""
    if prefs_module.PREFERENCES_PATH.is_file() and not force:
        typer.secho(
            f"{prefs_module.PREFERENCES_PATH} already exists — pass --force to overwrite",
            fg=typer.colors.YELLOW,
        )
        raise typer.Exit(1)
    path = prefs_module.save(prefs_module.Preferences())
    typer.secho(f"Wrote defaults to {path}", fg=typer.colors.GREEN)


@app.command("env")
def env() -> None:
    """Print the fully layered runtime configuration: packaged defaults ->
    ~/.reconmatrix/config.toml -> environment variables. Works with zero config."""
    console.print_json(Settings().model_dump_json())


def _coerce(raw: str, current: Any) -> Any:
    """Coerce a raw string to the type of the current preference value."""
    if isinstance(current, bool):
        return raw.lower() in {"1", "true", "yes", "y", "on"}
    if isinstance(current, int):
        return int(raw)
    if isinstance(current, float):
        return float(raw)
    if isinstance(current, list):
        return [p.strip() for p in raw.split(",") if p.strip()]
    return raw
