"""Nuclei scanner integration.

Reads ``next-stage/nuclei_targets.txt`` (live hosts + interesting URLs), runs nuclei
with JSONL output, and parses each finding into a :class:`VulnFinding`.
Templates are kept in the user's ``~/.cache/reconmatrix/nuclei-templates/`` cache so
multiple scans share them without re-cloning every run; the scanner invokes
``nuclei -update-templates`` on first use when the cache is empty.
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import subprocess
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from reconmatrix.nextstage.findings import Severity, Validation, VulnFinding, parse_severity
from reconmatrix.nextstage.plugin_base import (
    NextStageContext,
    ScannerCommand,
    ScannerRaw,
    VulnScanner,
)

_TEMPLATES_DIR_ENV = "RECONMATRIX_NUCLEI_TEMPLATES"
_DEFAULT_CACHE = Path.home() / ".cache" / "reconmatrix" / "nuclei-templates"


def _resolve_templates_dir() -> Path:
    override = os.environ.get(_TEMPLATES_DIR_ENV)
    if override:
        return Path(override).expanduser()
    return _DEFAULT_CACHE


def _ensure_templates(path: Path) -> None:
    """Make sure the templates dir exists and has content. If empty, call
    ``nuclei -update-templates`` into it. Errors are swallowed; a missing template
    tree simply means nuclei runs with its defaults."""
    try:
        path.mkdir(parents=True, exist_ok=True)
        has_any = any(path.rglob("*.yaml"))
    except OSError:
        return
    if has_any:
        return
    if not shutil.which("nuclei"):
        return
    with contextlib.suppress(subprocess.SubprocessError, OSError):
        subprocess.run(
            ["nuclei", "-update-templates", "-ud", str(path)],
            timeout=300,
            capture_output=True,
            check=False,
        )


class NucleiScanner(VulnScanner):
    name = "nuclei"
    description = "ProjectDiscovery nuclei — community template engine"
    requires_binary = "nuclei"
    timeout_seconds = 1800
    weight = 20  # heavy, run after built-ins
    keep_partial_on_timeout = True  # nuclei streams one JSONL match per finding

    # Severity gate per aggressive flag. NORMAL caps at medium+; AGGRESSIVE includes
    # low + info templates (the volume is large but useful under the Operator's eye).
    _SEVERITIES_NORMAL = "medium,high,critical"
    _SEVERITIES_AGGRESSIVE = "info,low,medium,high,critical"

    def prepare(self, ctx: NextStageContext) -> ScannerCommand | None:
        targets = ctx.scope.filter_urls(list(dict.fromkeys(ctx.imported.nuclei_targets)))
        if not targets:
            # Fall back to the live_hosts list so nuclei still has something to chew on.
            targets = ctx.scope.filter_urls(list(dict.fromkeys(ctx.imported.live_hosts)))
        if not targets:
            return None
        templates_dir = _resolve_templates_dir()
        _ensure_templates(templates_dir)
        severities = (
            self._SEVERITIES_AGGRESSIVE if ctx.aggressive else self._SEVERITIES_NORMAL
        )
        argv = [
            "nuclei",
            "-silent",
            "-no-color",
            "-jsonl",
            "-stats",
            "-no-interactsh",
            "-severity", severities,
            "-l", "-",  # read targets from stdin via '-l -'
        ]
        if templates_dir.is_dir():
            argv += ["-t", str(templates_dir)]
        # Honour the rate governor's per-host advice as a floor for -rate-limit.
        decision = ctx.rate_governor.decide(ctx.imported.target)
        if decision.throttled:
            argv += ["-rate-limit", str(max(1, int(decision.requests_per_second)))]
        if ctx.aggressive:
            # Lower concurrency when aggressive so the broader template set stays polite.
            argv += ["-concurrency", "40"]
        else:
            argv += ["-concurrency", "25"]
        return ScannerCommand(
            argv=argv,
            stdin_data="\n".join(targets) + "\n",
            timeout_seconds=self.timeout_seconds,
        )

    def skip_reason(self, ctx: NextStageContext) -> str:
        return "no nuclei binary or no in-scope targets"

    def parse(self, raw: ScannerRaw, ctx: NextStageContext) -> Iterator[VulnFinding]:
        if not raw.log_path.is_file():
            return
        with raw.log_path.open() as handle:
            for raw_line in handle:
                line = raw_line.strip()
                if not line or not line.startswith("{"):
                    continue
                try:
                    data = json.loads(line)
                except json.JSONDecodeError:
                    continue
                finding = _row_to_finding(data)
                if finding is None:
                    continue
                if finding.url and not ctx.scope.url_in_scope(finding.url):
                    # Shouldn't normally happen — scope gate filtered inputs — but
                    # nuclei can emit a URL for a related asset (CDN, cache) after a
                    # redirect. Belt-and-braces: never surface an out-of-scope finding.
                    continue
                yield finding


def _row_to_finding(data: dict[str, Any]) -> VulnFinding | None:
    info = data.get("info") or {}
    name = str(info.get("name") or data.get("template-id") or "nuclei finding")
    severity = parse_severity(str(info.get("severity") or ""))
    url = data.get("matched-at") or data.get("host") or data.get("ip")
    if not url:
        return None
    description = str(info.get("description") or "").strip()
    cve = None
    cwe = None
    classification = info.get("classification") or {}
    cves = classification.get("cve-id") or []
    if isinstance(cves, list) and cves:
        cve = str(cves[0])
    cwes = classification.get("cwe-id") or []
    if isinstance(cwes, list) and cwes:
        cwe = str(cwes[0])
    cvss_score = None
    cvss_metrics = classification.get("cvss-metrics")  # optional
    if isinstance(cvss_metrics, str) and cvss_metrics.startswith("CVSS:"):
        pass  # keep raw in extra below; score is a separate field in nuclei output
    cvss_score_raw = classification.get("cvss-score")
    try:
        if cvss_score_raw is not None:
            cvss_score = float(cvss_score_raw)
    except (TypeError, ValueError):
        cvss_score = None
    evidence = str(data.get("extracted-results") or data.get("matcher-name") or "").strip()
    return VulnFinding(
        scanner="nuclei",
        finding_type=str(data.get("template-id") or "nuclei"),
        severity=severity,
        url=str(url),
        host=_host_of(str(url)),
        title=name,
        description=description,
        evidence=evidence,
        cve=cve,
        cwe=cwe,
        cvss=cvss_score,
        validation=Validation.CONFIRMED if severity != Severity.INFO else Validation.CANDIDATE,
        extra={
            "template_id": data.get("template-id"),
            "template_url": data.get("template-url"),
            "matcher_name": data.get("matcher-name"),
            "reference": info.get("reference"),
        },
    )


def _host_of(url: str) -> str:
    from urllib.parse import urlparse

    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""
