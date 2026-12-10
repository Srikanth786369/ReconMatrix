"""whois — domain registration intelligence (registrar, creation/expiry dates, name
servers). Free-text output varies by registry, so parsing is a best-effort line scan
over the handful of field names every major registrar's whois server emits.

If the ``whois`` binary is missing or its server fails, the plugin falls back to RDAP
(structured JSON over HTTPS, rendered back into the same whois-style text so ``parse``
is unchanged). Because RDAP needs no local binary, ``requires_binary`` is intentionally
unset — the plugin always runs and degrades to RDAP rather than being skipped.
"""

from __future__ import annotations

import asyncio
import re
import shutil
from collections.abc import Iterable, Iterator
from datetime import datetime

from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.application.services.target_hints import registrable_domain
from reconmatrix.core.domain.whois import WhoisRecord
from reconmatrix.core.enums import PipelineStage
from reconmatrix.infrastructure.external_apis.rdap import fetch_domain_rdap_text

_REGISTRAR_RE = re.compile(r"^Registrar:\s*(.+)$", re.I)
_CREATED_RE = re.compile(
    r"^(Creation Date|Registered On|Domain Registration Date):\s*(.+)$", re.I
)
_EXPIRY_RE = re.compile(
    r"^(Registry Expiry Date|Registrar Registration Expiration Date|"
    r"Expiration Date|Expiry Date):\s*(.+)$",
    re.I,
)
_NAME_SERVER_RE = re.compile(r"^Name Server:\s*(.+)$", re.I)


def _parse_date(raw_value: str) -> datetime | None:
    try:
        return datetime.fromisoformat(raw_value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None


class WhoisPlugin(Plugin[WhoisRecord]):
    name = "whois"
    stage = PipelineStage.WHOIS_DNS_INTEL
    # No requires_binary: the plugin falls back to RDAP when the whois binary is absent,
    # so it must run rather than be skipped by the orchestrator's missing-binary check.
    requires_binary = None
    optional_binaries = ("whois",)
    timeout_seconds = 30
    max_retries = 1

    def prepare(self, ctx: ScanContext) -> Command | None:
        if not ctx.target.scope.root_domains:
            return None
        # Query the registrable domain (eTLD+1), not the raw target: whois/RDAP only answer
        # for registrable domains, so a single-host scan of e.g. account.t-mobile.com must
        # look up t-mobile.com. A bare apex (or an unexpected non-domain) is used as-is.
        target = ctx.target.scope.root_domains[0]
        domain = registrable_domain(target) or target
        return Command(plugin_name=self.name, argv=["whois", domain])

    async def run(self, command: Command, ctx: ScanContext) -> RawOutput:
        domain = command.argv[-1]
        log_path = ctx.workspace.raw_log_path(self.name)
        log_path.parent.mkdir(parents=True, exist_ok=True)

        # 1) Prefer the local whois binary when it's installed and its server answers.
        if shutil.which("whois"):
            result = await ctx.process_runner.run(
                command, log_path, self.timeout_seconds, self.max_retries
            )
            if result.succeeded and log_path.exists() and log_path.stat().st_size > 0:
                return result

        # 2) Fall back to RDAP (rendered as whois-style text so parse() is unchanged).
        text = await asyncio.to_thread(
            fetch_domain_rdap_text, domain, float(self.timeout_seconds)
        )
        if text:
            log_path.write_text(text)
            return RawOutput(
                plugin_name=self.name,
                log_path=log_path,
                exit_code=0,
                duration_seconds=0.0,
                line_count=text.count("\n"),
            )

        # 3) Neither source produced data — FAILED, so --resume retries it.
        log_path.write_text("whois and RDAP both unavailable\n")
        return RawOutput(
            plugin_name=self.name,
            log_path=log_path,
            exit_code=1,
            duration_seconds=0.0,
            line_count=0,
        )

    def parse(self, raw: RawOutput) -> Iterator[WhoisRecord]:
        if not raw.succeeded:
            return
        text = raw.log_path.read_text(errors="replace")

        registrar: str | None = None
        created: datetime | None = None
        expiry: datetime | None = None
        name_servers: list[str] = []

        for line in text.splitlines():
            line = line.strip()
            if match := _REGISTRAR_RE.match(line):
                registrar = registrar or match.group(1).strip()
            elif match := _CREATED_RE.match(line):
                created = created or _parse_date(match.group(2))
            elif match := _EXPIRY_RE.match(line):
                expiry = expiry or _parse_date(match.group(2))
            elif match := _NAME_SERVER_RE.match(line):
                name_servers.append(match.group(1).strip().lower())

        if not any((registrar, created, expiry, name_servers)):
            return

        yield WhoisRecord(
            domain="",  # filled in by report(), which knows the scanned domain
            registrar=registrar,
            created_date=created,
            expiry_date=expiry,
            name_servers=sorted(set(name_servers)),
        )

    def report(self, parsed: Iterable[WhoisRecord], ctx: ScanContext) -> int:
        target = ctx.target.scope.root_domains[0] if ctx.target.scope.root_domains else None
        if target is None:
            return 0
        # Store the record under the registrable domain it actually describes.
        domain = registrable_domain(target) or target
        count = 0
        for record in parsed:
            ctx.repos.whois.upsert(record.model_copy(update={"domain": domain}))
            count += 1
        return count
