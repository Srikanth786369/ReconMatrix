"""httpx (ProjectDiscovery) — live-host probing: status, title, headers, redirect
chain, and a basic tech hint, on every resolved subdomain.

Named ``httpx_probe`` (not ``httpx``) to avoid shadowing the ``httpx`` Python HTTP
client package used elsewhere (e.g. the crt.sh plugin).
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator
from typing import Any

from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.core.domain.host import Host
from reconmatrix.core.domain.technology import Technology
from reconmatrix.core.enums import PipelineStage


def _split_tech(raw_tech: str) -> tuple[str, str | None]:
    """httpx tech-detect emits ``Name`` or ``Name:version`` — split them apart."""
    name, _, version = raw_tech.partition(":")
    return name.strip(), (version.strip() or None)


def _parse_duration_ms(value: object) -> float | None:
    if not isinstance(value, str) or not value.endswith("s"):
        return None
    try:
        return float(value[:-1]) * 1000
    except ValueError:
        return None


def _extract_redirect_chain(data: dict[str, Any]) -> list[str]:
    chain = data.get("chain") or []
    urls: list[str] = []
    for entry in chain:
        if isinstance(entry, dict) and entry.get("url"):
            urls.append(entry["url"])
        elif isinstance(entry, str):
            urls.append(entry)
    return urls


class HttpxPlugin(Plugin[Host]):
    name = "httpx"
    stage = PipelineStage.LIVE_HOST_DETECTION
    requires_binary = "httpx"
    timeout_seconds = 300
    max_retries = 0

    def __init__(self) -> None:
        # Technologies observed during parse(), keyed by host URL, upserted in report().
        # httpx runs with -tech-detect, so every probe already carries a Wappalyzer-style
        # fingerprint set — capturing it here gives the report a technology source even
        # when the dedicated WhatWeb plugin isn't installed.
        self._techs: list[tuple[str, str, str | None]] = []

    def prepare(self, ctx: ScanContext) -> Command | None:
        # Always probe the authorized apex (and its www host) in addition to any enumerated
        # subdomains. Passive enumeration can legitimately find nothing for a small site, yet
        # the main site lives at the apex — without this the apex went unprobed and httpx
        # returned zero live hosts (the reported symptom). Both are in scope (subdomains of
        # the apex), deduped against discovered names.
        names: list[str] = []
        seen: set[str] = set()
        for root in ctx.target.scope.root_domains:
            for host in (root, f"www.{root}"):
                if host not in seen:
                    seen.add(host)
                    names.append(host)
        for sub in ctx.repos.subdomains.list_all():
            if sub.name not in seen:
                seen.add(sub.name)
                names.append(sub.name)
        if not names:
            return None  # no domain scope (e.g. an IP-only scan): nothing to probe by name
        self._techs = []
        stdin_data = "\n".join(names) + "\n"
        return Command(
            plugin_name=self.name,
            argv=[
                "httpx",
                "-silent",
                "-json",
                "-status-code",
                "-title",
                "-location",
                "-tech-detect",
                "-irh",
                "-include-chain",
                "-follow-redirects",
            ],
            stdin_data=stdin_data,
        )

    def parse(self, raw: RawOutput) -> Iterator[Host]:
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
                url = data.get("url")
                if not url:
                    continue
                for raw_tech in data.get("tech") or []:
                    if not isinstance(raw_tech, str):
                        continue
                    name, version = _split_tech(raw_tech)
                    if name:
                        self._techs.append((str(url), name, version))
                headers = data.get("header") or {}
                resolved_ips = data.get("a") or []
                yield Host(
                    url=url,
                    subdomain_name=data.get("host"),
                    ip_address=resolved_ips[0] if resolved_ips else None,
                    is_live=not data.get("failed", False),
                    status_code=data.get("status_code"),
                    title=data.get("title"),
                    redirect_chain=_extract_redirect_chain(data),
                    headers={str(k): str(v) for k, v in headers.items()},
                    methods={data["method"]} if data.get("method") else set(),
                    response_time_ms=_parse_duration_ms(data.get("time")),
                )

    def report(self, parsed: Iterable[Host], ctx: ScanContext) -> int:
        count = 0
        host_ids: dict[str, int] = {}
        for host in parsed:
            host_ids[host.url] = ctx.repos.hosts.upsert(host)
            count += 1
        # parsed is fully consumed above, so self._techs is now populated.
        for url, name, version in self._techs:
            host_id = host_ids.get(url) or ctx.repos.hosts.get_id_by_url(url)
            if host_id is None:
                continue
            ctx.repos.technologies.upsert(
                Technology(
                    host_url=url,
                    name=name,
                    category=None,
                    version=version,
                    source_plugin=self.name,
                ),
                host_id,
            )
        return count
