"""ReconMatrix 02 — vulnerability-scanning CLI.

Usage shortcuts::

    reconmatrix-02 scan example.com              # auto-resolve the workspace
    reconmatrix-02 scan example.com-abc123       # by workspace basename
    reconmatrix-02 scan ./path/to/workspace      # by explicit path
    reconmatrix-02 doctor
    reconmatrix-02 report example.com            # re-render latest run's HTML/JSON
    reconmatrix-02 config show | set key=value   # preferences at ~/.reconmatrix/
"""

from __future__ import annotations

import asyncio
import shutil
from pathlib import Path

import typer

from reconmatrix import preferences as prefs_module
from reconmatrix.application.services.rate_governor import RateGovernor
from reconmatrix.cli.commands import config as config_cmd
from reconmatrix.nextstage import report as report_module
from reconmatrix.nextstage.loader import load_recon_workspace
from reconmatrix.nextstage.orchestrator import run_scanners
from reconmatrix.nextstage.plugins import default_scanners
from reconmatrix.nextstage.resolver import (
    WorkspaceMatch,
    WorkspaceNotFoundError,
    resolve_workspace,
)
from reconmatrix.nextstage.workspace import NextStageWorkspace

app = typer.Typer(
    add_completion=False,
    help=(
        "ReconMatrix 02 — runs vulnerability scanners against a finished recon handoff. "
        "Pass a domain, a workspace basename, or an explicit path; the CLI finds the "
        "workspace under ./reconmatrix-output/ for you. Strictly scope-gated."
    ),
    no_args_is_help=True,
)
# Shared config command group — identical under reconmatrix-01 and reconmatrix-02, so
# `config set recon.profile=deep` works the same from either stage (one shared file).
app.add_typer(config_cmd.app, name="config")


def _choose_workspace(matches: list[WorkspaceMatch], quiet: bool) -> Path:
    """When several workspaces match the user's query, ask them to pick one."""
    if len(matches) == 1:
        return matches[0].path
    if quiet:
        typer.secho(
            f"multiple workspaces matched; pass --workspace to pick one. "
            f"Candidates: {', '.join(m.name for m in matches)}",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(2)
    typer.echo("Multiple workspaces matched — pick one:")
    for idx, m in enumerate(matches, start=1):
        label = m.status if m.status != "unknown" else ""
        typer.echo(f"  {idx:>2}. {m.name:40s}  target={m.target or '?'}  {label}")
    while True:
        answer = typer.prompt(f"Select [1-{len(matches)}]", default="1")
        try:
            idx = int(answer)
            if 1 <= idx <= len(matches):
                return matches[idx - 1].path
        except ValueError:
            pass
        typer.secho("please enter a valid number", fg=typer.colors.YELLOW)


@app.command()
def scan(
    target: str = typer.Argument(
        ...,
        help="Domain (example.com), workspace basename (example.com-abc123), or path.",
    ),
    aggressive: bool | None = typer.Option(
        None, "--aggressive/--no-aggressive", "-a/-A",
        help="Aggressive mode: wider severities, higher per-plugin caps. "
             "Default follows ~/.reconmatrix/preferences.toml.",
    ),
    concurrency: int | None = typer.Option(
        None, "--concurrency", "-c", help="Max scanners running in parallel."
    ),
    rate_limit: float | None = typer.Option(
        None, "--rate-limit", help="Baseline per-host RPS cap for scanners."
    ),
    only: list[str] = typer.Option(None, "--only", help="Run only these scanners (repeatable)."),
    skip: list[str] = typer.Option(None, "--skip", help="Skip these scanners (repeatable)."),
    quiet: bool = typer.Option(
        False, "--quiet", "-q", help="Non-interactive; fail if the target is ambiguous."
    ),
) -> None:
    """Scan a target. The workspace is resolved automatically from ``target``."""
    prefs = prefs_module.load().nextstage

    try:
        matches = resolve_workspace(target)
    except WorkspaceNotFoundError as exc:
        typer.secho(f"error: {exc}", fg=typer.colors.RED, err=True)
        typer.echo(
            "hint: run `reconmatrix-01 scan <domain>` first to produce a workspace."
        )
        raise typer.Exit(2) from exc
    workspace_path = _choose_workspace(matches, quiet=quiet)

    try:
        imported = load_recon_workspace(workspace_path)
    except (FileNotFoundError, ValueError) as exc:
        typer.secho(f"error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(2) from exc

    # Merge CLI flags with preferences. CLI wins when explicitly passed.
    agg = prefs.aggressive if aggressive is None else aggressive
    conc = prefs.concurrency if concurrency is None else concurrency
    rate = prefs.rate_limit if rate_limit is None else rate_limit
    only_scanners = only or prefs.only or []
    skip_scanners = skip or prefs.skip or []

    scanners = default_scanners()
    if only_scanners:
        wanted = {n.strip() for n in only_scanners if n.strip()}
        scanners = [s for s in scanners if s.name in wanted]
    if skip_scanners:
        drop = {n.strip() for n in skip_scanners if n.strip()}
        scanners = [s for s in scanners if s.name not in drop]
    if not scanners:
        typer.secho(
            "no scanners selected (check --only / --skip)", fg=typer.colors.YELLOW, err=True
        )
        raise typer.Exit(1)

    ns_workspace = NextStageWorkspace.create(workspace_path)
    typer.secho(
        f"\n⟶ ReconMatrix 02  target={imported.target}  "
        f"candidates={imported.total_candidate_count()}  scanners={len(scanners)}"
        f"  {'[aggressive]' if agg else ''}",
        fg=typer.colors.CYAN, bold=True,
    )
    typer.echo(f"  workspace : {workspace_path}")
    typer.echo(f"  output    : {ns_workspace.root}\n")

    def _progress(name: str, status: str, findings: int, note: str | None) -> None:
        colour = (
            typer.colors.GREEN if status in ("success", "ok")
            else typer.colors.RED if status == "failed"
            else typer.colors.YELLOW if status == "skipped"
            else typer.colors.WHITE
        )
        line = f"  [{status:>8s}]  {name:24s}  findings={findings}"
        if note:
            line += f"  — {note}"
        typer.secho(line, fg=colour)

    rg = RateGovernor(default_rps=rate)
    interrupted = False
    results: dict[str, tuple[str, int]] = {}
    try:
        results = asyncio.run(
            run_scanners(
                scanners,
                ns_workspace,
                imported,
                aggressive=agg,
                concurrency=conc,
                rate_governor=rg,
                on_progress=_progress,
            )
        )
    except KeyboardInterrupt:
        # Ctrl+C: scanners that already finished have written their findings to the DB.
        # Don't throw that away — fall through and build the report from what's saved.
        interrupted = True
        typer.secho(
            "\n  interrupted — writing a report from the scanners that finished…",
            fg=typer.colors.YELLOW,
        )

    # Always generate the report, even after an interrupt, so completed findings are usable.
    html_path = report_module.generate(
        ns_workspace, imported.target, theme=prefs.output_theme
    )
    total = sum(count for _, (status, count) in results.items() if status in ("success", "ok"))
    typer.echo("")
    if interrupted:
        typer.secho(
            "  stopped early (Ctrl+C) — report holds results from finished scanners only.",
            fg=typer.colors.YELLOW,
        )
    typer.secho(f"  findings total : {total}", fg=typer.colors.CYAN, bold=True)
    typer.echo(f"  HTML report    : {html_path}")
    typer.echo(f"  JSON report    : {ns_workspace.reports_dir / 'vuln_report.json'}")
    # Convenience: stable "latest" path so that
    # `xdg-open <workspace>/ReconMatrix-02-stage/latest/reports/vuln_report.html` always works.
    latest_report = (
        workspace_path / "ReconMatrix-02-stage" / "latest" / "reports" / "vuln_report.html"
    )
    typer.echo(f"  latest symlink : {latest_report}")


@app.command()
def report(
    target: str = typer.Argument(..., help="Workspace basename, domain, or path."),
    quiet: bool = typer.Option(False, "--quiet", "-q"),
) -> None:
    """Re-render HTML/JSON reports from the latest vuln-scan run of this workspace."""
    try:
        matches = resolve_workspace(target)
    except WorkspaceNotFoundError as exc:
        typer.secho(f"error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(2) from exc
    workspace_path = _choose_workspace(matches, quiet=quiet)
    ns = NextStageWorkspace.find_latest(workspace_path)
    if ns is None:
        typer.secho(
            f"no completed vuln-scan run under {workspace_path} — run `reconmatrix-02 scan` first",
            fg=typer.colors.RED, err=True,
        )
        raise typer.Exit(2)
    prefs = prefs_module.load().nextstage
    try:
        imported = load_recon_workspace(workspace_path)
        tgt = imported.target
    except Exception:
        tgt = workspace_path.name
    html_path = report_module.generate(ns, tgt, theme=prefs.output_theme)
    typer.echo(f"Regenerated: {html_path}")


@app.command()
def doctor() -> None:
    """Show which external scanner binaries + built-in probes are available."""
    typer.secho("ReconMatrix 02 — environment check\n", fg=typer.colors.CYAN, bold=True)
    typer.echo("External binaries:")
    for binary in ("nuclei", "sqlmap", "dalfox", "ffuf", "nikto", "wpscan", "subzy"):
        path = shutil.which(binary)
        if path:
            typer.secho(f"  [ok]  {binary:10s} {path}", fg=typer.colors.GREEN)
        else:
            typer.secho(f"  [--]  {binary:10s} not installed (plugin will skip cleanly)",
                        fg=typer.colors.YELLOW)
    typer.echo("")
    typer.echo("Built-in Python probes (always available):")
    for probe in ("cors-misconfig", "open-redirect", "jwt-inspect", "graphql-introspection"):
        typer.secho(f"  [ok]  {probe}", fg=typer.colors.GREEN)
    typer.echo("")
    typer.echo(f"Preferences file: {prefs_module.PREFERENCES_PATH}")
    if prefs_module.PREFERENCES_PATH.is_file():
        typer.secho("  (present — scan commands will read defaults from this file)",
                    fg=typer.colors.GREEN)
    else:
        typer.secho("  (missing — run `reconmatrix-02 config init` to create it)",
                    fg=typer.colors.YELLOW)


def main() -> None:
    app()


if __name__ == "__main__":
    main()
