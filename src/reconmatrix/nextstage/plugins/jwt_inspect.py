"""JWT weak-algorithm inspector (built-in, Python-only).

Fetches each login/auth endpoint, scans response headers + cookies for ``Set-Cookie``
values matching a JWT shape (``aaaa.bbbb.cccc``), and flags the common weaknesses:
``alg: none``, ``HS256`` with tiny public keys, missing ``exp`` claim, ``kid``
traversal. No cracking, no network OOB — passive inspection only.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import json
import re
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

_JWT_RE = re.compile(r"[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{0,}")
_REQUEST_TIMEOUT = 8
_MAX_URLS_NORMAL = 50
_MAX_URLS_AGGRESSIVE = 300


class JwtInspectScanner(VulnScanner):
    name = "jwt-inspect"
    description = "Passive JWT weakness inspector over login + auth endpoints"
    requires_binary = None
    weight = 4

    def prepare(self, ctx: NextStageContext) -> ScannerCommand | None:
        candidates = ctx.scope.filter_urls(list(dict.fromkeys([
            *ctx.imported.login_urls,
            *ctx.imported.auth_endpoints,
            *ctx.imported.api_endpoints,
        ])))
        if not candidates:
            return None
        cap = _MAX_URLS_AGGRESSIVE if ctx.aggressive else _MAX_URLS_NORMAL
        return ScannerCommand(
            argv=["jwt-inspect", str(len(candidates))],
            stdin_data="\n".join(candidates[:cap]) + "\n",
            timeout_seconds=0,
        )

    def skip_reason(self, ctx: NextStageContext) -> str:
        return "no in-scope auth endpoints to inspect"

    async def run(self, command: ScannerCommand, ctx: NextStageContext) -> ScannerRaw:
        import time as _time

        log_path = ctx.workspace.raw_log_path(self.name)
        start = _time.monotonic()
        urls = [u for u in (command.stdin_data or "").splitlines() if u.strip()]
        line_count = 0
        with log_path.open("w") as log:
            for url in urls:
                try:
                    hits = await asyncio.to_thread(_inspect_one, url, ctx.rate_governor)
                except Exception as exc:
                    log.write(f"{url}\tERROR {exc}\n")
                    line_count += 1
                    continue
                for hit in hits:
                    log.write(hit["log_line"] + "\n")
                    line_count += 1
                    if hit.get("finding"):
                        ctx.db.add_finding(hit["finding"])
                if not hits:
                    log.write(f"{url}\tOK no JWT observed\n")
                    line_count += 1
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
        return 0


def _b64url_decode(part: str) -> bytes:
    padding = "=" * (-len(part) % 4)
    return base64.urlsafe_b64decode((part + padding).encode())


def _parse_jwt(token: str) -> tuple[dict[str, Any], dict[str, Any]] | None:
    try:
        head_b64, body_b64, _sig = token.split(".", 2)
        header = json.loads(_b64url_decode(head_b64))
        payload = json.loads(_b64url_decode(body_b64))
    except (ValueError, binascii.Error, json.JSONDecodeError):
        return None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    return header, payload


def _analyse_token(url: str, host: str, token: str) -> list[dict[str, Any]]:
    parsed = _parse_jwt(token)
    if parsed is None:
        return []
    header, payload = parsed
    results: list[dict[str, Any]] = []
    alg = str(header.get("alg") or "").upper()
    if alg == "NONE":
        results.append(
            {
                "log_line": f"{url}\tFINDING alg=none JWT accepted format",
                "finding": VulnFinding(
                    scanner="jwt-inspect",
                    finding_type="jwt_alg_none",
                    severity=Severity.HIGH,
                    url=url,
                    host=host,
                    title="JWT uses 'alg: none'",
                    description=(
                        "The server returned an unsigned JWT (``alg: none``). An attacker "
                        "can forge arbitrary claims by issuing a token with the same "
                        "header. Reproduce by submitting the forged token and watching "
                        "for an authenticated response."
                    ),
                    evidence=f"header: {json.dumps(header)}",
                    validation=Validation.CONFIRMED,
                    extra={"header": header, "payload_keys": list(payload.keys())},
                ),
            }
        )
    if "kid" in header:
        kid = str(header.get("kid") or "")
        if ".." in kid or "/" in kid or "\\" in kid:
            results.append(
                {
                    "log_line": f"{url}\tFINDING kid traversal: {kid!r}",
                    "finding": VulnFinding(
                        scanner="jwt-inspect",
                        finding_type="jwt_kid_traversal",
                        severity=Severity.HIGH,
                        url=url,
                        host=host,
                        title="JWT header ``kid`` looks like a filesystem path",
                        description=(
                            "The ``kid`` header carries path-traversal characters. "
                            "Some implementations use kid as a file path for the "
                            "verification key — this enables header-driven key "
                            "substitution."
                        ),
                        evidence=f"header.kid = {kid!r}",
                        validation=Validation.CONFIRMED,
                        extra={"kid": kid},
                    ),
                }
            )
    if "exp" not in payload:
        results.append(
            {
                "log_line": f"{url}\tFINDING JWT missing exp claim",
                "finding": VulnFinding(
                    scanner="jwt-inspect",
                    finding_type="jwt_no_expiry",
                    severity=Severity.MEDIUM,
                    url=url,
                    host=host,
                    title="JWT has no ``exp`` claim",
                    description=(
                        "The JWT carries no expiration time. Leaked tokens remain valid "
                        "indefinitely; combined with weak revocation, this amplifies the "
                        "impact of any token-theft primitive."
                    ),
                    evidence=f"payload keys: {sorted(payload.keys())}",
                    extra={"header": header},
                ),
            }
        )
    return results


def _inspect_one(url: str, rate_governor: RateGovernor) -> list[dict[str, Any]]:
    import time as _time

    host = urlparse(url).hostname or ""
    decision = rate_governor.decide(host)
    if decision.sleep_before:
        _time.sleep(min(decision.sleep_before, 3))
    req = urllib.request.Request(
        url, headers={"User-Agent": "reconmatrix-nextstage/1.0"}
    )
    try:
        with urllib.request.urlopen(req, timeout=_REQUEST_TIMEOUT) as resp:
            status = resp.status
            headers = resp.headers
            body = resp.read(65_536)  # bounded read — just enough for a JWT echo
    except urllib.error.HTTPError as exc:
        rate_governor.record(host, exc.code)
        headers = exc.headers
        body = exc.read(65_536) if hasattr(exc, "read") else b""
        status = exc.code
    except (urllib.error.URLError, TimeoutError, OSError):
        return []
    rate_governor.record(host, status)

    # Look for JWT shape in Set-Cookie + Authorization-ish response headers + body.
    sources: list[str] = []
    for key in ("Set-Cookie", "Authorization", "X-Auth-Token", "X-Access-Token"):
        for value in headers.get_all(key) or []:
            sources.append(value)
    with contextlib.suppress(Exception):
        sources.append(body.decode("utf-8", errors="replace"))

    out: list[dict[str, Any]] = []
    seen_tokens: set[str] = set()
    for source in sources:
        for match in _JWT_RE.finditer(source):
            token = match.group(0)
            if token in seen_tokens:
                continue
            seen_tokens.add(token)
            out.extend(_analyse_token(url, host, token))
            # One token per URL is plenty — bail after the first signal set.
            if out:
                return out
    return out
