"""WhatWeb — CMS/framework/server/library fingerprinting against every live host.

Reads its input from the host repository (not from the httpx plugin directly) and
feeds hosts over stdin, one URL per line, the same pattern dnsx/httpx use.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator
from typing import Any

from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.core.domain.technology import Technology
from reconmatrix.core.enums import PipelineStage


def _first_value(plugin_data: Any) -> str | None:
    if not isinstance(plugin_data, dict):
        return None
    for key in ("version", "string", "os"):
        values = plugin_data.get(key)
        if isinstance(values, list) and values:
            return str(values[0])
    return None


class WhatWebPlugin(Plugin[Technology]):
    name = "whatweb"
    stage = PipelineStage.TECHNOLOGY_DETECTION
    requires_binary = "whatweb"
    timeout_seconds = 180
    max_retries = 0

    def prepare(self, ctx: ScanContext) -> Command | None:
        hosts = [h for h in ctx.repos.hosts.list_all() if h.is_live]
        if not hosts:
            return None
        stdin_data = "\n".join(h.url for h in hosts) + "\n"
        return Command(
            plugin_name=self.name,
            argv=["whatweb", "--no-errors", "--log-json=-", "-i", "-"],
            stdin_data=stdin_data,
        )

    def parse(self, raw: RawOutput) -> Iterator[Technology]:
        if not raw.succeeded:
            return
        with raw.log_path.open() as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                except json.JSONDecodeError:
                    continue
                target = data.get("target")
                plugins = data.get("plugins")
                if not target or not isinstance(plugins, dict):
                    continue
                for plugin_name, plugin_data in plugins.items():
                    if plugin_name in ("HTTPServer", "Title", "Cookies", "UncommonHeaders"):
                        category = "server" if plugin_name == "HTTPServer" else None
                    else:
                        category = None
                    yield Technology(
                        host_url=target,
                        name=plugin_name,
                        category=category,
                        version=_first_value(plugin_data),
                        source_plugin=self.name,
                    )

    def report(self, parsed: Iterable[Technology], ctx: ScanContext) -> int:
        count = 0
        for tech in parsed:
            host_id = ctx.repos.hosts.get_id_by_url(tech.host_url)
            if host_id is None:
                continue
            ctx.repos.technologies.upsert(tech, host_id)
            count += 1
        return count
