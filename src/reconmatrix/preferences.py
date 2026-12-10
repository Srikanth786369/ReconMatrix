"""Per-user preferences file — ``~/.reconmatrix/preferences.toml``.

The scan wizard reads these values as defaults instead of asking the hunter the same
seven questions on every run. Preferences never hard-override a flag passed on the
CLI; they are strictly defaults. A missing/invalid file falls back to the built-in
defaults silently.

Shape::

    [recon]        # ReconMatrix 01 (recon) defaults
    profile = "normal"            # fast | normal | deep | aggressive
    output_dir = "./reconmatrix-output"
    wpscan_enum = false
    exclusions = []               # list of glob patterns
    rate_limit = 0                # 0 = tool default
    threads = 0                   # 0 = tool default
    disabled_modules = []         # names of plugins to skip
    skip_prompts = false          # if true, never ask — use these values directly

    [nextstage]    # ReconMatrix 02 (vuln scan) defaults
    aggressive = false
    concurrency = 3
    rate_limit = 5.0
    only = []                     # if set, only run these scanners
    skip = []                     # scanners to skip
    output_theme = "auto"         # auto | light | dark (vuln HTML default theme)
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    # tomli_w writes TOML — optional; without it ``save`` falls back to a naive writer.
    import tomli_w

    _HAS_TOMLI_W = True
except ImportError:
    _HAS_TOMLI_W = False


_CONFIG_HOME = Path(
    os.environ.get("RECONMATRIX_CONFIG_HOME") or (Path.home() / ".reconmatrix")
)
PREFERENCES_PATH = _CONFIG_HOME / "preferences.toml"


@dataclass(slots=True)
class ReconPrefs:
    profile: str = "normal"
    output_dir: str = "./reconmatrix-output"
    wpscan_enum: bool = False
    exclusions: list[str] = field(default_factory=list)
    rate_limit: int = 0
    threads: int = 0
    disabled_modules: list[str] = field(default_factory=list)
    skip_prompts: bool = False


@dataclass(slots=True)
class NextStagePrefs:
    aggressive: bool = False
    concurrency: int = 3
    rate_limit: float = 5.0
    only: list[str] = field(default_factory=list)
    skip: list[str] = field(default_factory=list)
    output_theme: str = "auto"


@dataclass(slots=True)
class Preferences:
    recon: ReconPrefs = field(default_factory=ReconPrefs)
    nextstage: NextStagePrefs = field(default_factory=NextStagePrefs)

    def to_dict(self) -> dict[str, Any]:
        return {
            "recon": {
                "profile": self.recon.profile,
                "output_dir": self.recon.output_dir,
                "wpscan_enum": self.recon.wpscan_enum,
                "exclusions": list(self.recon.exclusions),
                "rate_limit": self.recon.rate_limit,
                "threads": self.recon.threads,
                "disabled_modules": list(self.recon.disabled_modules),
                "skip_prompts": self.recon.skip_prompts,
            },
            "nextstage": {
                "aggressive": self.nextstage.aggressive,
                "concurrency": self.nextstage.concurrency,
                "rate_limit": self.nextstage.rate_limit,
                "only": list(self.nextstage.only),
                "skip": list(self.nextstage.skip),
                "output_theme": self.nextstage.output_theme,
            },
        }


def load() -> Preferences:
    """Load preferences from disk. Never raises; a missing / bad file returns defaults."""
    if not PREFERENCES_PATH.is_file():
        return Preferences()
    try:
        data = tomllib.loads(PREFERENCES_PATH.read_text())
    except (tomllib.TOMLDecodeError, OSError):
        return Preferences()
    recon_tbl = data.get("recon") or {}
    nx_tbl = data.get("nextstage") or {}
    return Preferences(
        recon=ReconPrefs(
            profile=str(recon_tbl.get("profile") or "normal"),
            output_dir=str(recon_tbl.get("output_dir") or "./reconmatrix-output"),
            wpscan_enum=bool(recon_tbl.get("wpscan_enum", False)),
            exclusions=list(recon_tbl.get("exclusions") or []),
            rate_limit=int(recon_tbl.get("rate_limit") or 0),
            threads=int(recon_tbl.get("threads") or 0),
            disabled_modules=list(recon_tbl.get("disabled_modules") or []),
            skip_prompts=bool(recon_tbl.get("skip_prompts", False)),
        ),
        nextstage=NextStagePrefs(
            aggressive=bool(nx_tbl.get("aggressive", False)),
            concurrency=int(nx_tbl.get("concurrency") or 3),
            rate_limit=float(nx_tbl.get("rate_limit") or 5.0),
            only=list(nx_tbl.get("only") or []),
            skip=list(nx_tbl.get("skip") or []),
            output_theme=str(nx_tbl.get("output_theme") or "auto"),
        ),
    )


def save(prefs: Preferences) -> Path:
    """Write preferences to ``~/.reconmatrix/preferences.toml``. Creates parent dirs."""
    PREFERENCES_PATH.parent.mkdir(parents=True, exist_ok=True)
    data = prefs.to_dict()
    if _HAS_TOMLI_W:
        PREFERENCES_PATH.write_bytes(tomli_w.dumps(data).encode())
    else:
        PREFERENCES_PATH.write_text(_dump_toml(data))
    return PREFERENCES_PATH


def _dump_toml(data: dict[str, Any]) -> str:
    """Tiny TOML writer for our fixed, flat schema — stdlib only. Handles strings,
    booleans, ints, floats, and lists of strings. Good enough for the preferences
    file; falls back to tomli_w when the dependency is present."""
    lines: list[str] = []
    for table_name, table in data.items():
        if not isinstance(table, dict):
            continue
        lines.append(f"[{table_name}]")
        for key, value in table.items():
            lines.append(f"{key} = {_toml_value(value)}")
        lines.append("")
    return "\n".join(lines)


def _toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        escaped = value.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(v) for v in value) + "]"
    return f'"{str(value)}"'
