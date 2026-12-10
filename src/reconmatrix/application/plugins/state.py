"""Persisted plugin enable/disable state — the user-facing plugin-management layer.

A tiny JSON file (``~/.reconmatrix/plugins.json``) records which plugins the user has
disabled. It's read when a scan builds its registry (a disabled plugin is simply not
registered, so it never runs and never appears in the progress UI) and written by
``reconmatrix plugins enable|disable``. Absent file = nothing disabled = historical
behaviour, so this is fully backward-compatible.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

_STATE_PATH = Path.home() / ".reconmatrix" / "plugins.json"


@dataclass(slots=True)
class PluginState:
    disabled: set[str] = field(default_factory=set)
    path: Path = _STATE_PATH

    @classmethod
    def load(cls, path: Path | None = None) -> PluginState:
        # Resolve the default at call time (not at class-definition time) so the state
        # location stays overridable — including by tests.
        if path is None:
            path = _STATE_PATH
        try:
            data = json.loads(path.read_text())
        except (OSError, json.JSONDecodeError):
            return cls(path=path)
        disabled = data.get("disabled") if isinstance(data, dict) else None
        return cls(
            disabled={str(name) for name in disabled} if isinstance(disabled, list) else set(),
            path=path,
        )

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps({"disabled": sorted(self.disabled)}, indent=2) + "\n")

    def disable(self, name: str) -> None:
        self.disabled.add(name)

    def enable(self, name: str) -> None:
        self.disabled.discard(name)

    def is_enabled(self, name: str) -> bool:
        return name not in self.disabled
