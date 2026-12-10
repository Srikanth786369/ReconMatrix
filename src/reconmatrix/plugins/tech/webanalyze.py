"""WebAnalyze — a Wappalyzer-fingerprint technology source (stage TECHNOLOGY_DETECTION).

WebAnalyze (https://github.com/rverton/webanalyze) is a Go re-implementation of the
Wappalyzer fingerprint set, so this single plugin covers "WebAnalyze / Wappalyzer" as an
independent corroborating source alongside WhatWeb. It ``requires_binary="webanalyze"``,
so the orchestrator skips it cleanly when the binary isn't installed — the framework never
hard-depends on it, exactly like the other optional-tool plugins.

Emits ``Technology`` rows tagged ``source_plugin="webanalyze"`` that merge with the other
sources in ``merge_technologies`` (confidence + "detected by" provenance).
"""

from __future__ import annotations

import json
import os
import subprocess
import urllib.error
import urllib.request
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.core.domain.technology import Technology
from reconmatrix.core.enums import PipelineStage

# Wappalyzer fingerprint set that webanalyze expects. webanalyze itself ships an
# ``-update`` flag that writes ``technologies.json`` into the current directory on first
# use; most installs skip that step and the tool then fails on every scan with
# ``could not find the technologies file: technologies.json``. We cache the file in the
# user cache dir so it's shared across workspaces and we only re-fetch when it's missing.
_FINGERPRINTS_URL = (
    "https://raw.githubusercontent.com/enthec/webappanalyzer/main/src/technologies.json"
)
# webanalyze's -update endpoint (used as a fallback if the direct URL above fails).
_WEBANALYZE_UPDATE_TIMEOUT = 60


def _get(mapping: dict[str, Any], *keys: str) -> Any:
    """Case/shape-tolerant lookup — webanalyze's JSON keys differ across versions
    (``app_name`` vs ``AppName``, ``matches`` vs ``Matches``)."""
    for key in keys:
        if key in mapping and mapping[key] not in (None, ""):
            return mapping[key]
    return None


class WebAnalyzePlugin(Plugin[Technology]):
    name = "webanalyze"
    stage = PipelineStage.TECHNOLOGY_DETECTION
    requires_binary = "webanalyze"
    timeout_seconds = 180
    max_retries = 0

    def _hosts_file(self, ctx: ScanContext) -> Path:
        return ctx.workspace.raw_dir / "webanalyze-hosts.txt"

    @staticmethod
    def _fingerprints_cache_path() -> Path:
        """Shared cache location for ``technologies.json``. ``$XDG_CACHE_HOME`` or
        ``~/.cache`` so a long-running host doesn't re-download it every scan."""
        base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
        return Path(base) / "reconmatrix" / "webanalyze" / "technologies.json"

    def _ensure_fingerprints(self, ctx: ScanContext) -> Path | None:
        """Return the local path to ``technologies.json``, fetching it on first use.

        Resolution order:
        1. Cached copy at ``~/.cache/reconmatrix/webanalyze/technologies.json``.
        2. Direct download from the enthec/webappanalyzer repo (webanalyze's own source).
        3. ``webanalyze -update`` as a last-ditch fallback (writes into the raw dir).

        Returns ``None`` if every path fails — caller should then skip the plugin
        cleanly rather than running webanalyze with no fingerprints and failing.
        """
        cache = self._fingerprints_cache_path()
        if cache.is_file() and cache.stat().st_size > 1024:
            return cache
        cache.parent.mkdir(parents=True, exist_ok=True)

        # Direct HTTP fetch first — no reliance on webanalyze's bundled updater URL.
        try:
            req = urllib.request.Request(
                _FINGERPRINTS_URL,
                headers={"User-Agent": "reconmatrix-webanalyze/1.0"},
            )
            with urllib.request.urlopen(req, timeout=_WEBANALYZE_UPDATE_TIMEOUT) as resp:
                body = resp.read()
            if body and body.lstrip().startswith((b"{", b"[")):
                cache.write_bytes(body)
                return cache
        except (urllib.error.URLError, TimeoutError, OSError):
            pass

        # Fallback: let webanalyze download its own fingerprint file into the cache dir.
        try:
            result = subprocess.run(
                ["webanalyze", "-update"],
                cwd=str(cache.parent),
                timeout=_WEBANALYZE_UPDATE_TIMEOUT,
                capture_output=True,
                check=False,
            )
            if result.returncode == 0 and cache.is_file() and cache.stat().st_size > 1024:
                return cache
            # webanalyze writes into cwd by its own path; search for the file it made.
            for candidate in cache.parent.glob("technologies*.json"):
                if candidate.stat().st_size > 1024:
                    return candidate
        except (subprocess.SubprocessError, OSError, FileNotFoundError):
            pass
        return None

    def prepare(self, ctx: ScanContext) -> Command | None:
        hosts = [h for h in ctx.repos.hosts.list_all() if h.is_live]
        if not hosts:
            return None
        apps_path = self._ensure_fingerprints(ctx)
        if apps_path is None:
            # No fingerprints available; skip cleanly (the orchestrator records it as
            # skipped with the reason below) rather than invoking webanalyze and failing
            # with the "could not find technologies.json" error on every scan.
            self._skip_reason = (
                "webanalyze fingerprint file unavailable — install technologies.json "
                "at ~/.cache/reconmatrix/webanalyze/technologies.json or ensure outbound "
                "HTTPS to raw.githubusercontent.com is reachable"
            )
            return None
        hosts_file = self._hosts_file(ctx)
        hosts_file.parent.mkdir(parents=True, exist_ok=True)
        hosts_file.write_text("\n".join(h.url for h in hosts) + "\n")
        return Command(
            plugin_name=self.name,
            argv=[
                "webanalyze",
                "-apps", str(apps_path),
                "-hosts", str(hosts_file),
                "-output", "json",
                "-silent",
            ],
        )

    _skip_reason: str | None = None

    def skip_reason(self, ctx: ScanContext) -> str:
        return self._skip_reason or super().skip_reason(ctx)

    def parse(self, raw: RawOutput) -> Iterator[Technology]:
        if not raw.succeeded:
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
                if not isinstance(data, dict):
                    continue
                host = _get(data, "hostname", "Hostname", "host", "url")
                matches = _get(data, "matches", "Matches") or []
                if not host or not isinstance(matches, list):
                    continue
                for match in matches:
                    if not isinstance(match, dict):
                        continue
                    name = _get(match, "app_name", "AppName", "name", "App")
                    if not name:
                        continue
                    categories = _get(match, "categories", "Categories") or []
                    category = None
                    if isinstance(categories, list) and categories:
                        category = str(categories[0])
                    version = _get(match, "version", "Version")
                    yield Technology(
                        host_url=str(host),
                        name=str(name),
                        category=category,
                        version=str(version) if version else None,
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

    def cleanup(self, ctx: ScanContext) -> None:
        self._hosts_file(ctx).unlink(missing_ok=True)
