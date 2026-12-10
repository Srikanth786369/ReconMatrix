"""JavaScript library fingerprinting (RetireJS-style, by URL) — an extra technology
source (stage JAVASCRIPT_DISCOVERY).

Identifies front-end libraries and their versions from the collected ``.js``/``.mjs`` URLs
(filenames and CDN paths like ``.../jquery/3.6.0/jquery.min.js`` or
``jquery-3.6.0.min.js``) and records them as ``Technology`` rows tagged
``source_plugin="js-libraries"``, so they merge with the WhatWeb/WebAnalyze/header sources
in ``merge_technologies`` with a "detected by JavaScript" provenance.

No network and no external binary: it only reads URLs already in the repository — the
bodies were already fetched by the js-endpoints plugin, so this re-uses that discovery
rather than re-downloading. A library is attributed to the host that serves its script
(so self-hosted libraries land on the right host); third-party CDN scripts whose host is
not itself a probed host are skipped rather than mis-attributed. The fingerprint table
itself lives in ``services/js_fingerprint`` so the report inventory can share it.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator

from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.application.services.js_fingerprint import fingerprint_js_library
from reconmatrix.core.domain.technology import Technology
from reconmatrix.core.enums import PipelineStage

__all__ = ["JsLibraryFingerprintPlugin", "fingerprint_js_library"]


class JsLibraryFingerprintPlugin(Plugin[Technology]):
    name = "js-libraries"
    stage = PipelineStage.JAVASCRIPT_DISCOVERY
    requires_binary = None
    timeout_seconds = 30
    max_retries = 0

    def prepare(self, ctx: ScanContext) -> Command | None:
        if not any(
            u.path.lower().endswith((".js", ".mjs")) for u in ctx.repos.urls.list_all()
        ):
            return None
        return Command(plugin_name=self.name, argv=[])

    async def run(self, command: Command, ctx: ScanContext) -> RawOutput:
        log_path = ctx.workspace.raw_log_path(self.name)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        line_count = 0
        with log_path.open("w") as out:
            for url in ctx.repos.urls.list_all():
                if not url.path.lower().endswith((".js", ".mjs")):
                    continue
                fingerprint = fingerprint_js_library(url.raw_url)
                if fingerprint is None:
                    continue
                name, category, version = fingerprint
                out.write(
                    json.dumps(
                        {
                            "host_url": f"{url.scheme}://{url.host}",
                            "name": name,
                            "category": category,
                            "version": version,
                        }
                    )
                    + "\n"
                )
                line_count += 1
        return RawOutput(
            plugin_name=self.name,
            log_path=log_path,
            exit_code=0,
            duration_seconds=0.0,
            line_count=line_count,
        )

    def parse(self, raw: RawOutput) -> Iterator[Technology]:
        if not raw.log_path.exists():
            return
        with raw.log_path.open() as handle:
            for line in handle:
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    data = json.loads(stripped)
                except json.JSONDecodeError:
                    continue
                host_url = data.get("host_url")
                name = data.get("name")
                if not host_url or not name:
                    continue
                yield Technology(
                    host_url=host_url,
                    name=name,
                    category=data.get("category"),
                    version=data.get("version"),
                    source_plugin=self.name,
                )

    def report(self, parsed: Iterable[Technology], ctx: ScanContext) -> int:
        count = 0
        for tech in parsed:
            host_id = ctx.repos.hosts.get_id_by_url(tech.host_url)
            if host_id is None:
                # third-party CDN host that isn't itself a probed host — don't mis-attribute
                continue
            ctx.repos.technologies.upsert(tech, host_id)
            count += 1
        return count
