"""Dalfox XSS scanner integration.

Pipes ``next-stage/dalfox_targets.txt`` into ``dalfox pipe`` with JSON output and
parses each ``POC`` row into a confirmed finding.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from urllib.parse import urlparse

from reconmatrix.nextstage.findings import Severity, Validation, VulnFinding
from reconmatrix.nextstage.plugin_base import (
    NextStageContext,
    ScannerCommand,
    ScannerRaw,
    VulnScanner,
)


class DalfoxScanner(VulnScanner):
    name = "dalfox"
    description = "hahwul/dalfox XSS scanner"
    requires_binary = "dalfox"
    timeout_seconds = 600
    weight = 25
    keep_partial_on_timeout = True  # dalfox streams a JSON line per confirmed XSS

    def prepare(self, ctx: NextStageContext) -> ScannerCommand | None:
        targets = ctx.scope.filter_urls(list(dict.fromkeys(ctx.imported.dalfox_targets)))
        if not targets:
            return None
        # Rate-limit dalfox when the governor says the host is unhappy.
        decision = ctx.rate_governor.decide(ctx.imported.target)
        argv = [
            "dalfox",
            "pipe",
            "--silence",
            "--skip-mining-dom",   # we already have the param inventory from recon
            "--skip-mining-dict",
            "--skip-bav",          # skip the broken-auth checks — out of scope for XSS
            "--format", "json",
            # Bound each HTTP request so a tarpitting/WAF'd host can't stall the whole run
            # on a handful of hung connections — dalfox still tests every target+payload.
            "--timeout", "7",
            # dalfox writes JSON-per-line to stdout; let it stream for our log capture
        ]
        if decision.throttled:
            argv += ["--delay", "500"]  # ms between requests
            argv += ["--worker", "20"]
        else:
            argv += ["--worker", "50"]
        if not ctx.aggressive:
            # In normal mode cap scope to fastest coverage: skip the slow headless check.
            argv += ["--skip-headless"]
        return ScannerCommand(
            argv=argv,
            stdin_data="\n".join(targets) + "\n",
            timeout_seconds=self.timeout_seconds,
        )

    def skip_reason(self, ctx: NextStageContext) -> str:
        return "no dalfox binary or no in-scope XSS targets"

    def parse(self, raw: ScannerRaw, ctx: NextStageContext) -> Iterator[VulnFinding]:
        if not raw.log_path.is_file():
            return
        # dalfox JSON output is one dict per line on findings. Non-JSON banner lines are ignored.
        with raw.log_path.open() as handle:
            for line in handle:
                line = line.strip()
                if not line or not line.startswith("{"):
                    continue
                try:
                    data = json.loads(line)
                except json.JSONDecodeError:
                    continue
                url = data.get("data") or data.get("url") or data.get("poc_url")
                if not url:
                    continue
                severity_raw = str(data.get("severity") or "medium").lower()
                severity = (
                    Severity.HIGH if severity_raw == "high"
                    else Severity.MEDIUM if severity_raw == "medium"
                    else Severity.LOW
                )
                evidence_type = str(data.get("type") or data.get("cwe") or "XSS")
                payload = str(data.get("payload") or "")
                param = str(data.get("param") or data.get("parameter") or "")
                if not ctx.scope.url_in_scope(str(url)):
                    continue
                yield VulnFinding(
                    scanner="dalfox",
                    finding_type="xss",
                    severity=severity,
                    url=str(url),
                    host=urlparse(str(url)).hostname or "",
                    parameter=param or None,
                    title=f"Reflected/Stored XSS via `{param or 'parameter'}`",
                    description=(
                        f"dalfox confirmed XSS of type `{evidence_type}` using the "
                        f"payload shown in the evidence block. Follow the PoC URL in "
                        f"a browser to reproduce."
                    ),
                    evidence=(f"PoC URL: {url}\nPayload: {payload}"),
                    cwe="CWE-79",
                    validation=Validation.CONFIRMED,
                    extra={
                        "type": evidence_type,
                        "payload": payload,
                        "message": data.get("message_str") or data.get("message"),
                    },
                )
