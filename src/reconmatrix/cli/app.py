"""Root Typer application — ``reconmatrix scan <target>`` is the primary entry point."""

from __future__ import annotations

import typer

from reconmatrix.cli.banner import get_version
from reconmatrix.cli.commands import config as config_cmd
from reconmatrix.cli.commands import manage as manage_cmd
from reconmatrix.cli.commands import plugins as plugins_cmd
from reconmatrix.cli.commands.doctor import doctor
from reconmatrix.cli.commands.resume import resume
from reconmatrix.cli.commands.scan import scan
from reconmatrix.cli.commands.wizard import wizard

app = typer.Typer(
    name="reconmatrix",
    help=(
        "ReconMatrix Recon — professional attack-surface discovery for bug bounty "
        "hunters. Recon only: no vulnerability scanning, no exploitation."
    ),
    no_args_is_help=True,
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"reconmatrix-recon {get_version()}")
        raise typer.Exit()


@app.callback()
def _root(
    version: bool = typer.Option(
        False,
        "--version",
        "-V",
        help="Show the ReconMatrix version and exit.",
        callback=_version_callback,
        is_eager=True,
    ),
) -> None:
    """ReconMatrix Recon — professional attack-surface discovery for bug bounty hunters."""


app.command("scan")(scan)
app.command("resume")(resume)
app.command("wizard")(wizard)
app.command("doctor")(doctor)
app.command("report")(manage_cmd.report)
app.command("stats")(manage_cmd.stats)
app.command("diff")(manage_cmd.diff)
app.command("api")(manage_cmd.api)
app.command("update")(manage_cmd.update)
app.add_typer(plugins_cmd.app, name="plugins")
app.add_typer(config_cmd.app, name="config")
app.add_typer(manage_cmd.workspace_app, name="workspace")
app.add_typer(manage_cmd.cache_app, name="cache")


def main() -> None:
    app()


if __name__ == "__main__":
    main()
