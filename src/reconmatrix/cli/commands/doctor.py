"""``reconmatrix doctor`` — banner + environment, recon-tool, and API-key health check."""

from __future__ import annotations

import shutil
import subprocess  # noqa: S404 - read-only identity probe of the httpx binary

import typer
from rich.console import Console

from reconmatrix.bootstrap import build_default_registry
from reconmatrix.cli.banner import render_banner
from reconmatrix.cli.doctor import (
    gather_key_statuses,
    gather_tool_statuses,
    install_hint,
    installed_count,
    render_doctor,
)
from reconmatrix.cli.environment import (
    Check,
    Level,
    check_config,
    check_go_path,
    check_httpx_identity,
    check_path_conflicts,
    check_python,
    check_raw_sockets,
    check_requirements,
    check_virtualenv,
    check_workspace,
    detect_platform,
    platform_install_hint,
    render_checks,
)
from reconmatrix.infrastructure.config.settings import Settings

console = Console()


def _httpx_help() -> str | None:
    try:
        done = subprocess.run(  # noqa: S603,S607 - fixed argv, read-only
            ["httpx", "-version"],
            capture_output=True,
            text=True,
            timeout=5,
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return f"{done.stdout}\n{done.stderr}"


def gather_environment_checks(plugin_binaries: set[str]) -> list[Check]:
    checks: list[Check] = [check_python(), check_virtualenv(), *check_requirements()]
    settings: Settings | None = None

    def _load() -> None:
        nonlocal settings
        settings = Settings()

    checks.append(check_config(_load))
    if settings is not None:
        checks.append(check_workspace(settings.workspace_base_dir))
    go = check_go_path(shutil.which)
    if go:
        checks.append(go)
    httpx = check_httpx_identity(_httpx_help, installed=shutil.which("httpx") is not None)
    if httpx:
        checks.append(httpx)
    checks.extend(check_path_conflicts(plugin_binaries))
    checks.append(check_raw_sockets())
    return checks


def doctor(
    fix: bool = typer.Option(
        False, "--fix", help="Print install commands for the recon tools that are missing."
    ),
) -> None:
    """Show the ReconMatrix banner and check the environment, recon tools and API keys.
    A missing tool is never fatal — the plugin using it is simply skipped at scan time.
    ``--fix`` additionally prints OS-appropriate install commands (it never runs them).
    Exits 1 when an error-level check fails (e.g. a missing Python dependency)."""
    render_banner(console)
    registry = build_default_registry()
    tool_statuses = gather_tool_statuses(registry)
    plugin_binaries = {s.binary for s in tool_statuses if s.used_by}
    checks = gather_environment_checks(plugin_binaries)
    render_checks(console, checks)
    key_statuses = gather_key_statuses(Settings()) if not _has_config_error(checks) else []
    render_doctor(console, tool_statuses, key_statuses)

    used = [s for s in tool_statuses if s.used_by]
    used_installed, used_total = installed_count(used)
    _, total = installed_count(tool_statuses)
    console.print(
        f"\n[bold]{used_installed}/{used_total}[/bold] tools used by plugins are installed "
        f"[dim]({total - used_total} further known tools are optional extras no plugin "
        "runs)[/dim]."
    )
    errors = [c for c in checks if c.level is Level.ERROR]
    warnings = [c for c in checks if c.level is Level.WARN]
    missing_used = used_total - used_installed
    console.print(
        f"[bold]Summary:[/bold] {len(errors)} error(s), {len(warnings)} warning(s), "
        f"{missing_used} plugin tool(s) missing (those plugins are skipped)."
    )

    if fix:
        platform = detect_platform()
        missing = [status for status in used if not status.installed]
        if not missing:
            console.print(
                "\n[green]Nothing to fix — every tool a plugin uses is installed.[/green]"
            )
        else:
            pm = platform.package_manager or "no supported package manager detected"
            console.print(
                f"\n[bold]Install the missing tools[/bold] [dim]({platform.pretty}; {pm})."
                " Review each command before running it — nothing is run for you.[/dim]"
            )
            for status in missing:
                hint = platform_install_hint(status.binary, platform, install_hint(status.binary))
                line = (
                    f"  [cyan]{status.binary}[/cyan]: {hint}"
                    if hint
                    else (f"  [cyan]{status.binary}[/cyan]: [dim]see the tool's homepage[/dim]")
                )
                console.print(line)
    if errors:
        raise typer.Exit(1)


def _has_config_error(checks: list[Check]) -> bool:
    return any(c.name == "Configuration" and c.level is Level.ERROR for c in checks)
