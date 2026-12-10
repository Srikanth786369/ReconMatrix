"""Registry of all known plugins, grouped by pipeline stage in registration order."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from reconmatrix.application.plugins.base import Plugin
from reconmatrix.core.enums import PipelineStage


class PluginRegistry:
    def __init__(self) -> None:
        self._by_stage: dict[PipelineStage, list[Plugin[Any]]] = defaultdict(list)

    def register(self, plugin: Plugin[Any]) -> None:
        self._by_stage[plugin.stage].append(plugin)

    def plugins_for(self, stage: PipelineStage) -> list[Plugin[Any]]:
        return list(self._by_stage.get(stage, []))

    def all_plugins(self) -> list[Plugin[Any]]:
        return [plugin for plugins in self._by_stage.values() for plugin in plugins]

    def stages_in_use(self) -> list[PipelineStage]:
        return list(self._by_stage.keys())
