"""Startup banner — ASCII logo + version, shown by the wizard and doctor commands."""

from __future__ import annotations

from rich.console import Console
from rich.text import Text

from reconmatrix import package_version

_LOGO = r"""
 ____                       __  __       _        _
|  _ \ ___  ___ ___  _ __  |  \/  | __ _| |_ _ __(_)_  __
| |_) / _ \/ __/ _ \| '_ \ | |\/| |/ _` | __| '__| \ \/ /
|  _ <  __/ (_| (_) | | | || |  | | (_| | |_| |  | |>  <
|_| \_\___|\___\___/|_| |_||_|  |_|\__,_|\__|_|  |_/_/\_\
                   Stage 01 · Recon
"""


def get_version() -> str:
    return package_version()


def render_banner(console: Console) -> None:
    console.print(Text(_LOGO, style="bold cyan"))
    console.print(
        Text.assemble(
            ("ReconMatrix 01 ", "bold cyan"),
            (f"v{get_version()}", "dim"),
            ("  —  attack-surface discovery (recon only)", "dim"),
        )
    )
    console.print()
