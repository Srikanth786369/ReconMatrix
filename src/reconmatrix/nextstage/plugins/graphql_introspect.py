"""GraphQL introspection leak probe (built-in, Python-only).

POSTs an ``__schema`` introspection query to every GraphQL endpoint the recon pass
discovered. A response that returns a populated ``__schema`` is a disclosure finding
(usually medium): it hands an attacker the entire typed API surface including internal
mutations, admin fields, and argument signatures.
"""

from __future__ import annotations

import asyncio
import json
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

_INTROSPECTION_QUERY = (
    "query IntrospectionQuery { __schema { types { name } queryType { name } "
    "mutationType { name } subscriptionType { name } } }"
)
_REQUEST_TIMEOUT = 10


class GraphqlIntrospectionScanner(VulnScanner):
    name = "graphql-introspection"
    description = "GraphQL introspection leak probe"
    requires_binary = None
    weight = 5

    def prepare(self, ctx: NextStageContext) -> ScannerCommand | None:
        candidates = ctx.scope.filter_urls(list(dict.fromkeys(ctx.imported.graphql_endpoints)))
        if not candidates:
            return None
        return ScannerCommand(
            argv=["graphql-introspect", str(len(candidates))],
            stdin_data="\n".join(candidates) + "\n",
            timeout_seconds=0,
        )

    def skip_reason(self, ctx: NextStageContext) -> str:
        return "no in-scope GraphQL endpoints"

    async def run(self, command: ScannerCommand, ctx: NextStageContext) -> ScannerRaw:
        import time as _time

        log_path = ctx.workspace.raw_log_path(self.name)
        start = _time.monotonic()
        urls = [u for u in (command.stdin_data or "").splitlines() if u.strip()]
        line_count = 0
        with log_path.open("w") as log:
            for url in urls:
                result = await asyncio.to_thread(_probe_one, url, ctx.rate_governor)
                log.write(result["log_line"] + "\n")
                line_count += 1
                if result.get("finding"):
                    ctx.db.add_finding(result["finding"])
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


def _probe_one(url: str, rate_governor: RateGovernor) -> dict[str, Any]:
    import time as _time

    host = urlparse(url).hostname or ""
    decision = rate_governor.decide(host)
    if decision.sleep_before:
        _time.sleep(min(decision.sleep_before, 3))
    body = json.dumps({"query": _INTROSPECTION_QUERY}).encode()
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "reconmatrix-nextstage/1.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=_REQUEST_TIMEOUT) as resp:
            status = resp.status
            payload = resp.read(512 * 1024)
    except urllib.error.HTTPError as exc:
        rate_governor.record(host, exc.code)
        return {"log_line": f"{url}\tHTTP {exc.code}", "finding": None}
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {"log_line": f"{url}\tERROR {exc}", "finding": None}
    rate_governor.record(host, status)
    try:
        data = json.loads(payload)
    except json.JSONDecodeError:
        return {"log_line": f"{url}\tnon-JSON response status={status}", "finding": None}
    schema = ((data.get("data") or {}).get("__schema")) if isinstance(data, dict) else None
    if not schema or not isinstance(schema, dict):
        return {"log_line": f"{url}\tOK no __schema returned (status={status})", "finding": None}
    types = schema.get("types") or []
    type_count = len(types) if isinstance(types, list) else 0
    finding = VulnFinding(
        scanner="graphql-introspection",
        finding_type="graphql_introspection_enabled",
        severity=Severity.MEDIUM,
        url=url,
        host=host,
        title="GraphQL introspection exposed",
        description=(
            "The GraphQL endpoint answers ``__schema`` introspection queries. This "
            "hands an attacker the full type/operation catalogue — often including "
            "internal mutations and admin-only fields that would otherwise require "
            "reverse engineering."
        ),
        evidence=f"POST {url} returned __schema with {type_count} types",
        validation=Validation.CONFIRMED,
        extra={"type_count": type_count, "query_type": (schema.get("queryType") or {}).get("name")},
    )
    return {"log_line": f"{url}\tFINDING types={type_count}", "finding": finding}
