"""Declarative, reproducible scan configuration (docs/ARCHITECTURE.md section 1 — the
Scope Engine).

A ``ScanConfig`` captures everything the interactive wizard asks for — target, scope
exclusions, mode, rate/threads, and per-feature toggles — as data, so a scan can be driven
non-interactively and reproducibly from a JSON or YAML file:

    reconmatrix scan --config scope.yaml

Feature toggles map onto the existing plugin-disable mechanism (a disabled feature simply
disables its plugins), so this layer adds *no* new execution path — it feeds the same
``excluded_patterns`` / ``disabled_plugins`` the wizard already produces.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from reconmatrix.core.enums import ScanMode

# Feature name -> the plugin(s) it enables. A feature toggled off adds its plugins to the
# disabled set. Features with no dedicated toggleable plugin (api/graphql/websocket are
# driven by url-classifier + JS analysis) are intentionally absent — they ride along.
FEATURE_PLUGINS: dict[str, tuple[str, ...]] = {
    "directory_bruteforce": ("feroxbuster",),
    "recursive_discovery": ("adaptive-directories",),
    "cloud_enumeration": ("cloud-buckets", "cloud-ip-assets"),
    "screenshots": ("gowitness",),
    "secret_detection": ("secret-scanner",),
    "javascript_analysis": ("js-endpoints", "js-libraries"),
    "source_maps": ("sourcemap-intel",),
    "screenshot_ocr": ("screenshot-ocr",),
    "robots_sitemap": ("robots-sitemap",),
}


class FeatureToggles(BaseModel):
    """Per-capability on/off switches (all default on, preserving historical behaviour)."""

    directory_bruteforce: bool = True
    recursive_discovery: bool = True
    cloud_enumeration: bool = True
    screenshots: bool = True
    secret_detection: bool = True
    javascript_analysis: bool = True
    api_discovery: bool = True
    graphql: bool = True
    websocket: bool = True
    source_maps: bool = True
    screenshot_ocr: bool = True
    robots_sitemap: bool = True
    historical_diff: bool = True


class ScanConfig(BaseModel):
    """A complete, serializable scan specification."""

    target: str
    excluded: list[str] = Field(default_factory=list)
    mode: ScanMode = ScanMode.NORMAL
    workspace_dir: str | None = None
    rate_limit: int | None = None
    threads: int | None = None
    wpscan_enum: bool = False
    disabled_plugins: list[str] = Field(default_factory=list)
    features: FeatureToggles = Field(default_factory=FeatureToggles)

    @classmethod
    def from_mapping(cls, data: dict[str, Any]) -> ScanConfig:
        return cls.model_validate(data)

    @classmethod
    def from_file(cls, path: Path) -> ScanConfig:
        """Load from a ``.json``/``.yaml``/``.yml`` file (format chosen by extension)."""
        text = path.read_text()
        if path.suffix.lower() in (".yaml", ".yml"):
            import yaml  # declared dependency; imported lazily so JSON works without it

            data = yaml.safe_load(text) or {}
        else:
            data = json.loads(text)
        if not isinstance(data, dict):
            raise ValueError(f"scan config must be a mapping, got {type(data).__name__}")
        return cls.from_mapping(data)

    def disabled_plugin_set(self) -> set[str]:
        """The plugins to disable: explicit ``disabled_plugins`` plus every plugin belonging
        to a feature toggled off. Screenshots off also disables screenshot OCR (dependent)."""
        disabled = set(self.disabled_plugins)
        toggles = self.features.model_dump()
        for feature, plugins in FEATURE_PLUGINS.items():
            if feature in toggles and not toggles[feature]:
                disabled.update(plugins)
        if not self.features.screenshots:
            disabled.update(FEATURE_PLUGINS["screenshot_ocr"])
        return disabled

    def to_yaml(self) -> str:
        import yaml

        return str(yaml.safe_dump(self.model_dump(mode="json"), sort_keys=False))

    def to_json(self) -> str:
        return json.dumps(self.model_dump(mode="json"), indent=2) + "\n"
