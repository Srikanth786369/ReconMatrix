"""Runs the interesting-asset rule engine (``application/services/interesting.py``)
over every collected URL. A sibling of ``UrlClassifierPlugin`` in the same stage — not
an external tool, just a rule pass over already-collected data.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from urllib.parse import urlsplit

from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.application.services.interesting import detect_url_findings
from reconmatrix.core.domain.finding import InterestingFinding
from reconmatrix.core.enums import FindingType, PipelineStage

# Finding types that identify a *service instance* (a tool reachable on a host), where the
# specific URL path is incidental. Wayback/gau surface thousands of deep links under one
# instance (``/jira/browse/GS-1``, ``/jira/browse/GS-2`` …); emitting a finding per URL
# floods the report with hundreds of rows that all point at the same Jira/Grafana. These
# collapse to one finding per (host, tool). For every other type the endpoint identity is
# its (host, path) — so query-string variants of one page (``/login?redirectTo=A`` vs
# ``…=B``, which wayback dumps by the hundred) collapse to one, while genuinely distinct
# paths (``/login``, ``/login/facebook``) stay distinct testing targets.
_INSTANCE_FINDING_TYPES = frozenset({FindingType.DEVOPS_TOOL, FindingType.DATABASE_CONSOLE})


def dedupe_findings(
    findings: Iterable[InterestingFinding],
) -> Iterator[InterestingFinding]:
    """Collapse redundant findings, preserving the first occurrence (and its URL) and the
    original order. Instance-style findings (devops tool / DB console) dedupe per
    ``(type, host, tool)``; all others dedupe per ``(type, host, path)``, ignoring the query
    string so one page reached via many query variants is a single finding."""
    seen: set[tuple[FindingType, str, str | None]] = set()
    for finding in findings:
        parts = urlsplit(finding.url or "")
        host = parts.hostname or ""
        if finding.finding_type in _INSTANCE_FINDING_TYPES:
            key = (finding.finding_type, host, finding.note)
        else:
            key = (finding.finding_type, host, parts.path)
        if key in seen:
            continue
        seen.add(key)
        yield finding


class InterestingFindingDetectorPlugin(Plugin[None]):
    name = "interesting-finding-detector"
    stage = PipelineStage.URL_CLASSIFICATION
    requires_binary = None
    timeout_seconds = 60
    max_retries = 0

    def prepare(self, ctx: ScanContext) -> Command | None:
        if not ctx.repos.urls.list_all():
            return None
        return Command(plugin_name=self.name, argv=[])

    async def run(self, command: Command, ctx: ScanContext) -> RawOutput:
        log_path = ctx.workspace.raw_log_path(self.name)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.write_text("")
        return RawOutput(
            plugin_name=self.name,
            log_path=log_path,
            exit_code=0,
            duration_seconds=0.0,
            line_count=0,
        )

    def parse(self, raw: RawOutput) -> Iterator[None]:
        return iter(())

    # Statuses we treat as "definitely dead": the URL was actively probed and the server
    # answered with a hard-negative. Soft-404s / 401 / 403 stay in the candidate bucket
    # because they can still be gold (gated login, ACL'd path, auth wall in front of a
    # real admin panel). ``None`` means never probed — also kept as a candidate.
    _DEAD_STATUSES = frozenset({404, 410, 451})

    def _iter_findings(self, ctx: ScanContext) -> Iterator[InterestingFinding]:
        for url in ctx.repos.urls.list_all():
            # Skip URLs the active probe proved dead. Waybackurls / gau historically dump
            # thousands of long-gone paths; emitting a candidate per dead path explodes
            # the unvalidated-candidates table without adding signal.
            if url.status_code in self._DEAD_STATUSES:
                continue
            yield from detect_url_findings(url, source_plugin=self.name)

    def report(self, parsed: Iterable[None], ctx: ScanContext) -> int:
        count = 0
        # Collapse redundant findings (one Jira reached via thousands of deep URLs; one
        # login page reached via hundreds of ?redirectTo= variants) before persisting.
        for finding in dedupe_findings(self._iter_findings(ctx)):
            ctx.repos.findings.add(finding)
            count += 1
        return count
