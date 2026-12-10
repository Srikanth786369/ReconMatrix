"""Shared test fixtures.

The autouse fixture below keeps the whole suite away from the developer's real
``~/.reconmatrix/`` directory. Without it, tests that exercise the scan wizard read the
user's actual ``preferences.toml`` — so a developer who has run ``config set`` locally
(e.g. ``skip_prompts=true``, which makes the wizard stop prompting) sees different
behaviour than a clean checkout, and CI depends on machine state. Pointing the config
home at a throwaway directory makes every test see the built-in defaults unless it writes
its own preferences file, and guarantees no test can clobber real user config.
"""

from __future__ import annotations

import pytest

import reconmatrix.preferences as prefs_module


@pytest.fixture(autouse=True)
def _isolate_reconmatrix_config(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A dedicated temp dir — not the test's own ``tmp_path`` — so tests that assert their
    # ``tmp_path`` is empty (no workspace written) aren't tripped by this config folder.
    cfg_home = tmp_path_factory.mktemp("reconmatrix-config")
    monkeypatch.setenv("RECONMATRIX_CONFIG_HOME", str(cfg_home))
    monkeypatch.setattr(prefs_module, "_CONFIG_HOME", cfg_home, raising=False)
    monkeypatch.setattr(prefs_module, "PREFERENCES_PATH", cfg_home / "preferences.toml")
