"""amass — subdomain enumeration, passive by default with an opt-in active/brute mode.

Mode selection follows the scan mode (see :class:`~reconmatrix.core.enums.ScanMode`):

* ``FAST`` / ``NORMAL`` — ``-passive`` only (no direct interaction with the target), the
  historical default.
* ``DEEP`` — adds ``-active -brute``: DNS brute forcing and active resolution to maximise
  *discovery*. This is still reconnaissance (finding assets), never exploitation, and is
  opt-in — a user only reaches it with ``--mode deep`` — mirroring the active directory
  brute forcing the framework already does with feroxbuster.

Two long-standing problems this plugin solves:

* **"amass times out frequently and its findings are discarded."** amass is told to
  self-terminate via its own ``-timeout`` a little *before* the process runner's hard
  timeout, so it exits cleanly having flushed every subdomain it found. If it is still
  killed by the hard timeout, :meth:`parse` reads the partial log anyway and
  :meth:`validate` treats "timed out but produced results" as a usable success — findings
  are **never** thrown away.
* **Transient failures.** ``max_retries`` lets the process runner retry a non-timeout
  failure (e.g. a momentary network error) with backoff.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator

from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.application.services.normalizer import is_valid_hostname
from reconmatrix.application.services.scope_matcher import filter_in_scope_subdomains
from reconmatrix.core.domain.subdomain import Subdomain
from reconmatrix.core.enums import PipelineStage, ScanMode

# Seconds of headroom left between amass's self-imposed ``-timeout`` and the process
# runner's hard kill, so amass has time to flush results and exit cleanly.
_GRACE_SECONDS = 30


class AmassPlugin(Plugin[Subdomain]):
    name = "amass"
    stage = PipelineStage.SUBDOMAIN_ENUM
    requires_binary = "amass"
    # Generous base budget (amass is slow on large targets); the scan mode scales it
    # (FAST 0.5x, DEEP 3x) via the process runner's timeout multiplier.
    timeout_seconds = 300
    max_retries = 1

    def skip_reason(self, ctx: ScanContext) -> str:
        roots = ctx.target.scope.root_domains
        if roots and roots[0] not in ctx.target.scope.wildcard_domains:
            return (
                "single-host scope (bare domain) — subdomain enumeration not authorized; "
                "scan *.<domain> to enable it"
            )
        return super().skip_reason(ctx)

    def prepare(self, ctx: ScanContext) -> Command | None:
        if not ctx.target.scope.root_domains:
            return None
        domain = ctx.target.scope.root_domains[0]
        if domain not in ctx.target.scope.wildcard_domains:
            return None  # single-host scope (bare domain) — subdomain enum not authorized

        mode = ctx.config.scan_mode if ctx.config else ScanMode.NORMAL
        multiplier = ctx.config.mode_profile.timeout_multiplier if ctx.config else 1.0

        argv = ["amass", "enum", "-d", domain, "-silent", "-nocolor"]
        if mode in (ScanMode.DEEP, ScanMode.AGGRESSIVE):
            # Maximum discovery: active resolution + DNS brute forcing. AGGRESSIVE also
            # enables alterations so amass permutes discovered subdomain stems.
            argv += ["-active", "-brute"]
            if mode is ScanMode.AGGRESSIVE:
                argv += ["-alts"]
        else:
            argv += ["-passive"]

        # Tell amass to stop itself just before the hard timeout so it flushes results
        # and exits 0 rather than being SIGKILLed mid-write. amass -timeout is in minutes.
        effective_seconds = round(self.timeout_seconds * multiplier)
        amass_timeout_minutes = max(1, (effective_seconds - _GRACE_SECONDS) // 60)
        argv += ["-timeout", str(amass_timeout_minutes)]

        return Command(plugin_name=self.name, argv=argv)

    def validate(self, raw: RawOutput) -> bool:
        if raw.succeeded:
            return True
        # A hard timeout that still streamed subdomains to the log is a usable partial
        # result: keep it (parse reads the partial log) and checkpoint it done rather than
        # forcing a resume to redo an enumeration that already exhausted its time budget.
        return raw.timed_out and raw.line_count > 0

    def parse(self, raw: RawOutput) -> Iterator[Subdomain]:
        # Deliberately does NOT gate on raw.succeeded: on a timeout the log holds every
        # subdomain amass found before it was stopped, and those must not be discarded.
        # is_valid_hostname + the scope filter in report() keep any error text out.
        if not raw.log_path.exists():
            return
        with raw.log_path.open() as handle:
            for line in handle:
                name = line.strip().lower()
                if name and is_valid_hostname(name):
                    yield Subdomain(name=name, source_plugins={self.name})

    def report(self, parsed: Iterable[Subdomain], ctx: ScanContext) -> int:
        in_scope = filter_in_scope_subdomains(parsed, ctx.target.scope)
        return ctx.repos.subdomains.upsert_many(in_scope)
