"""CORS misconfiguration probe (built-in, Python-only).

Picks API/auth endpoints from the recon handoff, sends each one an ``Origin: evil.tld``
request and inspects the response for permissive ``Access-Control-Allow-Origin`` +
``Access-Control-Allow-Credentials`` combinations. No evasion — honours the rate
governor and skips hosts the WAF plugin flagged as hard-blocked.
"""

from __future__ import annotations

import asyncio
import urllib.error
import urllib.request
from collections.abc import Iterable, Iterator
from typing import Any
from urllib.parse import urlparse

from reconmatrix.application.services.rate_governor import RateGovernor
from reconmatrix.nextstage.findings import Severity, Validation, VulnFinding
from reconmatrix.nextstage.plugin_base import (
    NextStageContext,
    ScannerCommand,
    ScannerRaw,
    VulnScanner,
)

_EVIL_ORIGIN = "https://reconmatrix-cors-probe.example"
_REQUEST_TIMEOUT = 8
_MAX_PROBES_PER_RUN_NORMAL = 150
_MAX_PROBES_PER_RUN_AGGRESSIVE = 500


class CorsMisconfigScanner(VulnScanner):
    name = "cors-misconfig"
    description = "Reflected-origin CORS misconfiguration probe over API + auth endpoints"
    requires_binary = None
    weight = 2  # cheap, run early so findings are already on the dashboard

    def prepare(self, ctx: NextStageContext) -> ScannerCommand | None:
        candidates = list(dict.fromkeys(
            [
                *ctx.imported.api_endpoints,
                *ctx.imported.auth_endpoints,
                *ctx.imported.graphql_endpoints,
            ]
        ))
        candidates = ctx.scope.filter_urls(candidates)
        if not candidates:
            return None
        cap = _MAX_PROBES_PER_RUN_AGGRESSIVE if ctx.aggressive else _MAX_PROBES_PER_RUN_NORMAL
        candidates = candidates[:cap]
        # We don't shell out — the "command" is a no-op argv, and run() below ignores
        # it. Stashing the target list in stdin_data keeps the orchestrator's "target
        # count" progress metric meaningful.
        return ScannerCommand(
            argv=["cors-probe", str(len(candidates))],
            stdin_data="\n".join(candidates) + "\n",
            timeout_seconds=0,
        )

    def skip_reason(self, ctx: NextStageContext) -> str:
        return "no in-scope API/auth endpoints in recon_export"

    async def run(self, command: ScannerCommand, ctx: NextStageContext) -> ScannerRaw:
        import time as _time

        from reconmatrix.nextstage.plugin_base import utcnow_iso

        log_path = ctx.workspace.raw_log_path(self.name)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        start = _time.monotonic()
        urls = [u for u in (command.stdin_data or "").splitlines() if u.strip()]
        line_count = 0
        with log_path.open("w") as log:
            log.write(f"# cors-misconfig started at {utcnow_iso()}; {len(urls)} targets\n")
            for url in urls:
                result = await asyncio.to_thread(_probe_one, url, ctx.rate_governor)
                log.write(result["log_line"] + "\n")
                line_count += 1
                if result["finding"]:
                    _store_finding(ctx, result["finding"])
            log.write(f"# cors-misconfig finished at {utcnow_iso()}\n")

        return ScannerRaw(
            plugin_name=self.name,
            log_path=log_path,
            exit_code=0,
            duration_seconds=_time.monotonic() - start,
            line_count=line_count,
        )

    def parse(self, raw: ScannerRaw, ctx: NextStageContext) -> Iterator[VulnFinding]:
        # Findings already stored inside run(). parse() is a no-op for this plugin —
        # same pattern recon's interesting-finding-detector uses.
        return iter(())

    def report(self, parsed: Iterable[VulnFinding], ctx: NextStageContext) -> int:
        # Findings written inline during run(); report() reports the count.
        return len(ctx.db.list_findings())  # overapproximation ok for the progress note


def _probe_one(url: str, rate_governor: RateGovernor) -> dict[str, Any]:
    """Blocking per-URL probe. Returns a dict with log_line + optional finding."""
    host = urlparse(url).hostname or ""
    decision = rate_governor.decide(host)
    if decision.sleep_before:
        import time as _time

        _time.sleep(min(decision.sleep_before, 3))
    req = urllib.request.Request(
        url,
        headers={
            "Origin": _EVIL_ORIGIN,
            "User-Agent": "reconmatrix-nextstage/1.0",
            "Accept": "*/*",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=_REQUEST_TIMEOUT) as resp:
            status = resp.status
            acao = resp.headers.get("Access-Control-Allow-Origin") or ""
            acac = resp.headers.get("Access-Control-Allow-Credentials") or ""
    except urllib.error.HTTPError as exc:
        rate_governor.record(host, exc.code)
        return {"log_line": f"{url}\tHTTP {exc.code}", "finding": None}
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {"log_line": f"{url}\tERROR {exc}", "finding": None}
    rate_governor.record(host, status)

    permissive = False
    reason = None
    acac_true = acac.strip().lower() == "true"
    if acao == _EVIL_ORIGIN:
        permissive = True
        reason = f"ACAO reflects arbitrary Origin ({acao})"
    elif acao == "*" and acac_true:
        permissive = True
        reason = "ACAO=* combined with Allow-Credentials:true"
    elif acao == "null" and acac_true:
        permissive = True
        reason = "ACAO=null combined with Allow-Credentials:true"

    if not permissive:
        return {
            "log_line": f"{url}\tOK status={status} acao={acao!r} acac={acac!r}",
            "finding": None,
        }

    severity = Severity.HIGH if acac_true else Severity.MEDIUM
    finding = VulnFinding(
        scanner="cors-misconfig",
        finding_type="cors_permissive_origin",
        severity=severity,
        url=url,
        host=host,
        title="Permissive CORS policy allows cross-origin reads",
        description=(
            "The endpoint reflects an attacker-controlled Origin in Access-Control-"
            "Allow-Origin. Combined with Allow-Credentials:true this lets a malicious "
            "site read authenticated responses on behalf of the victim user."
        ),
        evidence=(
            f"Request: Origin: {_EVIL_ORIGIN}\n"
            f"Response: Access-Control-Allow-Origin: {acao}\n"
            f"          Access-Control-Allow-Credentials: {acac or '(absent)'}"
        ),
        validation=Validation.CONFIRMED,
        extra={"acao": acao, "acac": acac, "status": status, "detection": reason},
    )
    return {"log_line": f"{url}\tFINDING {reason}", "finding": finding}


def _store_finding(ctx: NextStageContext, finding: VulnFinding) -> None:
    ctx.db.add_finding(finding)
