"""Writes the collected report data as pretty-printed JSON."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def export_json(data: dict[str, Any], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True, default=str) + "\n")
