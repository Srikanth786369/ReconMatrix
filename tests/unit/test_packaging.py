"""Packaging guard: no source file may be git-ignored. Hatchling honours .gitignore when
building wheels, so an over-broad ignore pattern (``workspace*/`` once matched
``src/reconmatrix/infrastructure/workspace/``) silently drops modules from installs while
editable installs keep working.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SRC = _REPO_ROOT / "src" / "reconmatrix"


def test_no_package_source_is_gitignored() -> None:
    if shutil.which("git") is None or not (_REPO_ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    sources = [str(p.relative_to(_REPO_ROOT)) for p in _SRC.rglob("*") if p.is_file()]
    sources = [s for s in sources if "__pycache__" not in s]
    completed = subprocess.run(
        ["git", "check-ignore", "--no-index", "--stdin"],
        cwd=_REPO_ROOT,
        input="\n".join(sources),
        capture_output=True,
        text=True,
        check=False,
    )
    ignored = completed.stdout.split()
    assert not ignored, f"package files excluded by .gitignore: {ignored}"
