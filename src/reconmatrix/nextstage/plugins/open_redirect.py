"""Open-redirect probe (built-in, Python-only).

Reads the recon pass's ``parameter_urls.txt`` entries and, for any URL whose query
carries a redirect-style key (``redirect``, ``next``, ``url``, …), replaces the value
with an attacker-controlled URL and inspects the response's ``Location`` header for
cross-host redirection.
"""

from __future__ import annotations

import asyncio
import urllib.error
import urllib.request
from collections.abc import Iterable, Iterator
from collections.abc import Iterator as TypingIterator  # noqa: F401 - kept for type clarity
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from reconmatrix.application.services.rate_governor import RateGovernor
from reconmatrix.nextstage.findings import Severity, Validation, VulnFinding
from reconmatrix.nextstage.plugin_base import (
    NextStageContext,
    ScannerCommand,
    ScannerRaw,
    VulnScanner,
)

_REDIRECT_KEYS = frozenset(
    {"redirect", "redirect_uri", "return_url", "returnurl", "return", "next",
     "url", "continue", "dest", "destination", "goto", "redir", "callback"}
)
_CANARY = "https://reconmatrix-redirect-probe.example/"
_REQUEST_TIMEOUT = 8
_MAX_PROBES_NORMAL = 100
_MAX_PROBES_AGGRESSIVE = 400


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Capture the Location header without following it."""

    def http_error_302(self, req, fp, code, msg, headers):  # type: ignore[no-untyped-def]
        raise urllib.error.HTTPError(req.get_full_url(), code, msg, headers, fp)

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


class OpenRedirectScanner(VulnScanner):
    name = "open-redirect"
    description = "Open redirect probe via redirect-style query parameters"
    requires_binary = None
    weight = 3

    def prepare(self, ctx: NextStageContext) -> ScannerCommand | None:
        candidates: list[str] = []
        for url in ctx.imported.parameter_urls:
            parsed = urlparse(url)
            if not parsed.query:
                continue
            keys = {k.lower() for k, _ in parse_qsl(parsed.query, keep_blank_values=True)}
            if keys & _REDIRECT_KEYS:
                candidates.append(url)
        candidates = ctx.scope.filter_urls(list(dict.fromkeys(candidates)))
        if not candidates:
            return None
        cap = _MAX_PROBES_AGGRESSIVE if ctx.aggressive else _MAX_PROBES_NORMAL
        candidates = candidates[:cap]
        return ScannerCommand(
            argv=["open-redirect-probe", str(len(candidates))],
            stdin_data="\n".join(candidates) + "\n",
            timeout_seconds=0,
        )

    def skip_reason(self, ctx: NextStageContext) -> str:
        return "no in-scope parameter URLs with redirect-style keys"

    async def run(self, command: ScannerCommand, ctx: NextStageContext) -> ScannerRaw:
        import time as _time

        from reconmatrix.nextstage.plugin_base import utcnow_iso

        log_path = ctx.workspace.raw_log_path(self.name)
        start = _time.monotonic()
        urls = [u for u in (command.stdin_data or "").splitlines() if u.strip()]
        line_count = 0
        with log_path.open("w") as log:
            log.write(f"# open-redirect started at {utcnow_iso()}; {len(urls)} targets\n")
            for url in urls:
                result = await asyncio.to_thread(_probe_one, url, ctx.rate_governor)
                log.write(result["log_line"] + "\n")
                line_count += 1
                if result["finding"]:
                    ctx.db.add_finding(result["finding"])
            log.write(f"# open-redirect finished at {utcnow_iso()}\n")

        return ScannerRaw(
            plugin_name=self.name,
            log_path=log_path,
            exit_code=0,
            duration_seconds=_time.monotonic() - start,
            line_count=line_count,
        )

    def parse(self, raw: ScannerRaw, ctx: NextStageContext) -> Iterator[VulnFinding]:
        return iter(())

    def report(self, parsed: Iterable[VulnFinding], ctx: NextStageContext) -> int:
        return 0  # findings already inserted during run()


def _mutate_redirect_params(url: str) -> str:
    parsed = urlparse(url)
    params = parse_qsl(parsed.query, keep_blank_values=True)
    mutated = [
        (k, _CANARY if k.lower() in _REDIRECT_KEYS else v)
        for k, v in params
    ]
    return urlunparse(parsed._replace(query=urlencode(mutated, doseq=True)))


def _probe_one(url: str, rate_governor: RateGovernor) -> dict[str, Any]:
    import time as _time

    host = urlparse(url).hostname or ""
    decision = rate_governor.decide(host)
    if decision.sleep_before:
        _time.sleep(min(decision.sleep_before, 3))
    probe_url = _mutate_redirect_params(url)
    opener = urllib.request.build_opener(_NoRedirectHandler())
    opener.addheaders = [("User-Agent", "reconmatrix-nextstage/1.0")]
    try:
        with opener.open(probe_url, timeout=_REQUEST_TIMEOUT) as resp:
            # Server returned 200 directly (no redirect). Not vulnerable.
            rate_governor.record(host, resp.status)
            return {
                "log_line": f"{probe_url}\tOK no-redirect status={resp.status}",
                "finding": None,
            }
    except urllib.error.HTTPError as exc:
        status = exc.code
        rate_governor.record(host, status)
        if status not in (301, 302, 303, 307, 308):
            return {"log_line": f"{probe_url}\tHTTP {status}", "finding": None}
        location = exc.headers.get("Location") or ""
        if not location:
            return {"log_line": f"{probe_url}\tredirect without Location header", "finding": None}
        # Only flag when the Location points at our canary host or carries it as an
        # external absolute URL (naive relative redirects to /foo are NOT findings).
        target_host = urlparse(location).hostname or ""
        if not target_host:
            return {"log_line": f"{probe_url}\trelative redirect → {location}", "finding": None}
        if "reconmatrix-redirect-probe.example" not in target_host:
            return {
                "log_line": f"{probe_url}\tredirect → {location} (not canary)",
                "finding": None,
            }
        finding = VulnFinding(
            scanner="open-redirect",
            finding_type="open_redirect",
            severity=Severity.MEDIUM,
            url=probe_url,
            host=host,
            title="Open redirect via request parameter",
            description=(
                "The endpoint redirects to an attacker-controlled absolute URL supplied "
                "via a query parameter. Open redirects enable phishing landing pages "
                "and can bypass OAuth/SSO return-URL whitelists."
            ),
            evidence=(
                f"GET {probe_url}\nHTTP/1.1 {status}\nLocation: {location}"
            ),
            validation=Validation.CONFIRMED,
            extra={"status": status, "location": location},
        )
        return {"log_line": f"{probe_url}\tFINDING Location={location}", "finding": finding}
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {"log_line": f"{probe_url}\tERROR {exc}", "finding": None}
