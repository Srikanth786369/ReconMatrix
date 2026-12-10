"""Sensitive-file / exposure probe (stage EXPOSURE_DISCOVERY).

For every live host, GETs a curated set of high-value paths — ``.git/*``, backup archives,
``.env``/config files, and well-known sensitive files — and reports the ones whose
response actually *is* the sensitive content (see ``exposure_rules.is_exposed``, which
rejects single-page-app catch-all 200s). Read-only reconnaissance: it never downloads a
whole repo/backup, only probes for existence and records a lead.

No external binary: probing is done in-process with the stdlib (bounded concurrency,
capped body reads, a hard cap on total requests), the same pattern as the other
in-process plugins.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Iterable, Iterator

from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.application.services import http_client
from reconmatrix.application.services.exposure_rules import (
    EXPOSURE_RULES,
    ExposureRule,
    backup_candidates,
    content_severity,
    is_exposed,
)
from reconmatrix.core.domain.finding import InterestingFinding
from reconmatrix.core.enums import FindingType, PipelineStage, Severity

_DEFAULT_MAX_HOSTS = 15
_MAX_CONCURRENT_PROBES = 15
_MAX_TOTAL_PROBES = 1500
_MAX_BODY_BYTES = 8192
_PROBE_TIMEOUT_SECONDS = 8


def _probe(url: str) -> tuple[int, str, str] | None:
    """GET ``url``; return (status, content_type, body_prefix) or None on a network error."""
    response = http_client.fetch(
        url, timeout=float(_PROBE_TIMEOUT_SECONDS), max_bytes=_MAX_BODY_BYTES
    )
    if response is None:
        return None
    return response.status, response.content_type, response.body


class SensitiveFileProbePlugin(Plugin[InterestingFinding]):
    name = "sensitive-files"
    stage = PipelineStage.EXPOSURE_DISCOVERY
    requires_binary = None
    timeout_seconds = 120
    max_retries = 0
    weight = 2

    def _enabled(self, ctx: ScanContext) -> bool:
        cfg = getattr(ctx.config, "exposure", None)
        return bool(cfg.enabled) if cfg is not None else True

    def _hosts(self, ctx: ScanContext) -> list[str]:
        cfg = getattr(ctx.config, "exposure", None)
        limit = cfg.max_hosts if cfg is not None else _DEFAULT_MAX_HOSTS
        return [h.url for h in ctx.repos.hosts.list_all() if h.is_live][:limit]

    def skip_reason(self, ctx: ScanContext) -> str:
        return 'no live hosts to probe for exposed files (httpx detected none, or disabled)'

    def prepare(self, ctx: ScanContext) -> Command | None:
        if not self._enabled(ctx) or not self._hosts(ctx):
            return None
        return Command(plugin_name=self.name, argv=[])

    def _rules(self, ctx: ScanContext) -> list[ExposureRule]:
        rules = list(EXPOSURE_RULES)
        for domain in ctx.target.scope.root_domains:
            rules.extend(backup_candidates(domain))
        return rules

    async def run(self, command: Command, ctx: ScanContext) -> RawOutput:
        log_path = ctx.workspace.raw_log_path(self.name)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        hosts = self._hosts(ctx)
        rules = self._rules(ctx)

        # (host_base, rule) probe list, hard-capped so a big scope can't explode.
        probes: list[tuple[str, ExposureRule]] = [
            (host.rstrip("/"), rule) for host in hosts for rule in rules
        ][:_MAX_TOTAL_PROBES]

        semaphore = asyncio.Semaphore(_MAX_CONCURRENT_PROBES)

        async def _run_one(base: str, rule: ExposureRule) -> dict[str, object] | None:
            url = base + rule.path
            async with semaphore:
                result = await asyncio.to_thread(_probe, url)
            if result is None:
                return None
            status, content_type, body = result
            if not is_exposed(rule, status, content_type, body):
                return None
            return {
                "finding_type": rule.finding_type,
                "url": url,
                "severity": content_severity(rule, body),
                "status": status,
                "content_type": content_type,
            }

        results = await asyncio.gather(*(_run_one(base, rule) for base, rule in probes))

        line_count = 0
        with log_path.open("w") as out:
            for hit in results:
                if hit is None:
                    continue
                out.write(json.dumps(hit) + "\n")
                line_count += 1
        return RawOutput(
            plugin_name=self.name,
            log_path=log_path,
            exit_code=0,
            duration_seconds=0.0,
            line_count=line_count,
        )

    def parse(self, raw: RawOutput) -> Iterator[InterestingFinding]:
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
                url = data.get("url")
                raw_type = data.get("finding_type")
                if not url or not raw_type:
                    continue
                try:
                    finding_type = FindingType(raw_type)
                except ValueError:
                    finding_type = FindingType.SENSITIVE_FILE
                ctype = data.get("content_type") or "?"
                status = data.get("status")
                note = f"HTTP {status} · {ctype} · content validated"
                # The rule's severity reflects what the file *is* once its content matched
                # (robots.txt/security.txt/manifest → INFO); without carrying it, every hit
                # fell back to its type's baseline (sensitive_file → MEDIUM) in the risk score.
                try:
                    severity: Severity | None = Severity(str(data.get("severity")).lower())
                except ValueError:
                    severity = None
                yield InterestingFinding(
                    finding_type=finding_type,
                    url=url,
                    evidence=url,
                    note=note,
                    source_plugin=self.name,
                    severity=severity,
                    # is_exposed() matched the body against the file's expected shape.
                    confidence=90,
                    status_code=int(status) if isinstance(status, int) else None,
                )

    def report(self, parsed: Iterable[InterestingFinding], ctx: ScanContext) -> int:
        count = 0
        for finding in parsed:
            ctx.repos.findings.add(finding)
            count += 1
        return count
