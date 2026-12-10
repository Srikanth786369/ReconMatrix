"""``reconmatrix scan <target>`` — the one command most users need."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Any

import typer
from rich.console import Console

from reconmatrix.application.pipeline.progress import ProgressTracker
from reconmatrix.application.plugins.state import PluginState
from reconmatrix.application.services.scope_parsing import (
    ParsedScope,
    parse_entries,
    parse_scope_file,
)
from reconmatrix.application.services.target_hints import unknown_suffix_hint
from reconmatrix.application.use_cases.run_scan import run_scan
from reconmatrix.application.use_cases.run_scans import UnitResult, plan_units, write_index
from reconmatrix.bootstrap import build_default_registry
from reconmatrix.cli.ui import STATUS_MESSAGE, ScanProgressUI, format_duration
from reconmatrix.core.domain.target import Target, normalize_exclusion
from reconmatrix.core.enums import ScanMode, ScanStatus
from reconmatrix.core.events import EventBus
from reconmatrix.core.exceptions import ScopeError
from reconmatrix.infrastructure.config.scan_config import ScanConfig
from reconmatrix.infrastructure.config.settings import Settings

console = Console()


def _wants_interactive(
    config_file: str | None, *, yes: bool, non_interactive: bool
) -> bool:
    """Whether to launch the interactive Scope Wizard. Never when a config file drives the
    scan or the user asked to skip prompts; otherwise only when stdin is a real TTY, so a
    piped/redirected/CI invocation (and every CliRunner test) runs non-interactively."""
    if config_file or yes or non_interactive:
        return False
    try:
        return bool(sys.stdin.isatty())
    except (ValueError, OSError):
        return False


def scan(
    target: str | None = typer.Argument(
        None,
        help="Target(s): a domain (example.com, *.example.com), an IP/CIDR (1.2.3.4, "
        "10.0.0.0/24), or a comma/space list of them (or use --config / --scope-file).",
    ),
    scope_file: str | None = typer.Option(
        None, "--scope-file", help="File of targets, one per line (# comments allowed)."
    ),
    config_file: str | None = typer.Option(
        None, "--config", help="JSON/YAML scan config file (Scope Engine, non-interactive)."
    ),
    workspace_dir: str = typer.Option(
        None, "--workspace-dir", help="Base directory for scan workspaces (overrides config)."
    ),
    mode: ScanMode | None = typer.Option(
        None,
        "--mode",
        help="Scan mode: fast (quick, passive-leaning), normal (default), or deep "
        "(longer timeouts, maximum discovery). Overrides config when given.",
    ),
    wpscan_enum: bool = typer.Option(
        False,
        "--wpscan-enum",
        help="Enable opt-in WordPress enumeration (REST/XML-RPC/theme/plugins/version). "
        "Enumeration only — never a vulnerability scan, brute force, or exploit.",
    ),
    exclude: list[str] | None = typer.Option(
        None, "--exclude", help="Glob host pattern to exclude from scope (repeatable)."
    ),
    disable: list[str] | None = typer.Option(
        None, "--disable", help="Plugin name to disable for this run (repeatable)."
    ),
    no_historical_diff: bool = typer.Option(
        False, "--no-historical-diff", help="Skip the scan-over-scan diff at report time."
    ),
    force: bool = typer.Option(
        False, "--force", help="Re-run plugins even if already checkpointed as done."
    ),
    yes: bool = typer.Option(
        False,
        "--yes",
        "-y",
        help="Skip the interactive Scope Wizard and start immediately with defaults "
        "(non-interactive).",
    ),
    non_interactive: bool = typer.Option(
        False,
        "--non-interactive",
        help="Never prompt — run straight from the target/flags/config (for CI & scripts).",
    ),
) -> None:
    """Scan TARGET end to end — subdomain enumeration, DNS resolution, live-host
    detection, and onward.

    Interactive by default: in a terminal, ``reconmatrix scan`` (or ``reconmatrix scan
    example.com``) launches the **Scope Wizard** to pick scope, profile, modules,
    exclusions and rate limits before starting. Pass ``--yes``/``--non-interactive``, a
    ``--config`` file, or run in a non-TTY (pipe/CI) to skip the wizard and start straight
    away. Explicit CLI flags override matching config values."""
    # Interactive Scope Wizard (unified entry point — item 2). Only in a real terminal, and
    # never when a config file, --yes, or --non-interactive was given; a non-TTY (tests, CI,
    # pipes) always runs non-interactively so nothing ever blocks on a prompt.
    if _wants_interactive(config_file, yes=yes, non_interactive=non_interactive):
        from reconmatrix.cli.commands.wizard import run_scope_wizard

        run_scope_wizard(target)
        return

    config = ScanConfig.from_file(Path(config_file)) if config_file else None

    resolved_target = target or (config.target if config else None)
    if not resolved_target and not scope_file:
        raise typer.BadParameter(
            "provide a target argument, --scope-file, or a --config file with a target"
        )

    overrides: dict[str, Any] = {}
    if config and config.workspace_dir:
        overrides["workspace_base_dir"] = config.workspace_dir
    if workspace_dir:
        overrides["workspace_base_dir"] = workspace_dir
    if config:
        overrides["scan_mode"] = config.mode
    if mode is not None:
        overrides["scan_mode"] = mode
    settings = Settings(**overrides)

    if (config and config.wpscan_enum) or wpscan_enum:
        settings.cms.wpscan_enum = True
    if config and config.rate_limit is not None:
        settings.feroxbuster.rate_limit = config.rate_limit
    if config and config.threads is not None:
        settings.feroxbuster.threads = config.threads
    settings.enable_historical_diff = (
        (config.features.historical_diff if config else True) and not no_historical_diff
    )

    excluded = list(config.excluded) if config else []
    excluded += list(exclude or [])
    # Validate exclusions up front so a malformed one is a clear CLI error.
    try:
        for pattern in excluded:
            normalize_exclusion(pattern)
    except ScopeError as exc:
        raise typer.BadParameter(str(exc), param_hint="--exclude") from exc

    # Parse the scope: the target argument (which may be a comma/space list) plus an optional
    # scope file. Invalid entries are reported but never discard the valid ones.
    raw_values = [resolved_target] if resolved_target else []
    parsed = parse_entries(raw_values)
    if scope_file:
        try:
            file_scope = parse_scope_file(Path(scope_file))
        except ScopeError as exc:
            raise typer.BadParameter(str(exc), param_hint="--scope-file") from exc
        parsed = parse_entries([*parsed.values, *file_scope.values])
        parsed.errors.extend(file_scope.errors)
    for bad, message in parsed.errors:
        console.print(f"[yellow]skipped[/yellow] {bad}: {message}")
    if not parsed.entries:
        raise typer.BadParameter("no valid targets", param_hint="target / --scope-file")
    for domain in parsed.domains:
        hint = unknown_suffix_hint(domain)
        if hint:
            console.print(f"[yellow]warning[/yellow] {hint}")

    disabled: set[str] | None = None
    if config or disable:
        disabled = (config.disabled_plugin_set() if config else set()) | set(disable or [])
        disabled |= PluginState.load().disabled

    units = plan_units(parsed, excluded or None)
    if len(units) == 1:
        execute_scan(
            units[0].target.raw_input,
            settings,
            force=force,
            excluded_patterns=excluded or None,
            disabled_plugins=disabled,
            target_obj=units[0].target,
        )
    else:
        _execute_multi(parsed, settings, excluded or None, disabled, force)


def execute_scan(
    target: str,
    settings: Settings,
    force: bool = False,
    resume_scan_id: str | None = None,
    *,
    excluded_patterns: list[str] | None = None,
    disabled_plugins: set[str] | None = None,
    target_obj: Target | None = None,
) -> tuple[str, ScanStatus]:
    """Run a scan with a live progress UI and print the summary. Shared by the ``scan``,
    ``resume``, and ``wizard`` commands so the execution/UI wiring lives in one place.

    ``excluded_patterns`` / ``disabled_plugins`` come from the wizard's scope/module
    prompts; when omitted, the persisted plugin state and no exclusions apply (historical
    behaviour). The tracker is built from the SAME disabled set as the engine so the
    progress UI lists exactly the plugins that will run."""
    event_bus = EventBus()
    disabled = PluginState.load().disabled if disabled_plugins is None else disabled_plugins
    registry = build_default_registry(disabled)
    tracker = ProgressTracker(
        [(plugin.name, plugin.stage) for plugin in registry.all_plugins()]
    )
    tracker.attach(event_bus)
    ui = ScanProgressUI(console, tracker)

    async def _run() -> tuple[str, ScanStatus]:
        with ui:
            return await run_scan(
                target,
                settings,
                event_bus,
                resume_scan_id=resume_scan_id,
                force=force,
                excluded_patterns=excluded_patterns,
                disabled_plugins=disabled_plugins,
                prebuilt_target=target_obj,
            )

    scan_id, status = asyncio.run(_run())
    _print_summary(tracker, status, scan_id)
    return scan_id, status


def _execute_multi(
    parsed: ParsedScope,
    settings: Settings,
    excluded_patterns: list[str] | None,
    disabled_plugins: set[str] | None,
    force: bool,
) -> None:
    """Run several scope units, isolating failures, and print a combined summary. Each unit
    scans independently (its own workspace); one unit's failure never stops the others."""
    units = plan_units(parsed, excluded_patterns)
    console.print(
        f"[bold]Scanning {len(units)} targets[/bold] "
        f"[dim]({len(parsed.domains)} domain(s), "
        f"{'1 IP scope' if parsed.ip_ranges else 'no IP scope'})[/dim]\n"
    )
    results: list[UnitResult] = []
    for index, unit in enumerate(units, 1):
        console.print(f"[cyan]━ target {index}/{len(units)}:[/cyan] [bold]{unit.label}[/bold]")
        try:
            scan_id, status = execute_scan(
                unit.target.raw_input,
                settings,
                force=force,
                excluded_patterns=excluded_patterns,
                disabled_plugins=disabled_plugins,
                target_obj=unit.target,
            )
            results.append(UnitResult(unit.label, scan_id, status))
        except Exception as exc:  # noqa: BLE001 - isolate one target's failure from the rest
            console.print(f"[red]✗ {unit.label} failed:[/red] {exc}")
            results.append(UnitResult(unit.label, None, ScanStatus.FAILED, str(exc)))

    write_index(settings, parsed, results)
    console.print("\n[bold]All targets finished[/bold]")
    for result in results:
        mark = "[green]✓[/green]" if result.status is ScanStatus.COMPLETED else "[red]✗[/red]"
        detail = result.scan_id or (result.error or "")
        console.print(f"  {mark} {result.label}  [dim]{detail}[/dim]")


def _print_summary(tracker: ProgressTracker, status: ScanStatus, scan_id: str) -> None:
    snapshot = tracker.snapshot()
    total_items = sum(row.items for row in snapshot.rows)
    console.print(f"\n{STATUS_MESSAGE[status]} scan_id=[cyan]{scan_id}[/cyan]")
    console.print(
        f"[dim]elapsed[/dim] {format_duration(snapshot.elapsed_seconds)}  "
        f"[green]{snapshot.succeeded} ok[/green]  "
        f"[red]{snapshot.failed} failed[/red]  "
        f"[cyan]{snapshot.skipped} skipped[/cyan]  "
        f"[dim]items collected[/dim] {total_items}"
    )
    _print_skip_and_failure_reasons(snapshot)


def _print_skip_and_failure_reasons(snapshot: Any) -> None:
    """Show why plugins were skipped or failed, so the counts are explainable without
    opening the report. Skips (expected — missing tool or no eligible input) are separated
    from failures (unexpected)."""
    from reconmatrix.core.enums import PluginStatus

    skipped = [r for r in snapshot.rows if r.status is PluginStatus.SKIPPED]
    failed = [
        r for r in snapshot.rows
        if r.status in (PluginStatus.FAILED, PluginStatus.TIMED_OUT)
    ]
    if skipped:
        console.print(f"\n[cyan]Skipped ({len(skipped)})[/cyan] [dim]— expected, not errors:[/dim]")
        for row in sorted(skipped, key=lambda r: r.name):
            reason = row.message or "no eligible input"
            console.print(f"  [dim]•[/dim] {row.name}: [dim]{reason}[/dim]")
    if failed:
        console.print(f"\n[red]Failed / timed out ({len(failed)})[/red]:")
        for row in sorted(failed, key=lambda r: r.name):
            reason = row.message or "see raw log"
            console.print(f"  [red]•[/red] {row.name}: [dim]{reason}[/dim]")
