"""assetfinder — passive subdomain enumeration via cert-transparency and other sources."""

from __future__ import annotations

from collections.abc import Iterable, Iterator

from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.application.services.normalizer import is_valid_hostname
from reconmatrix.application.services.scope_matcher import filter_in_scope_subdomains
from reconmatrix.core.domain.subdomain import Subdomain
from reconmatrix.core.enums import PipelineStage


class AssetfinderPlugin(Plugin[Subdomain]):
    name = "assetfinder"
    stage = PipelineStage.SUBDOMAIN_ENUM
    requires_binary = "assetfinder"
    timeout_seconds = 60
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
        return Command(
            plugin_name=self.name,
            argv=["assetfinder", "--subs-only", domain],
        )

    def parse(self, raw: RawOutput) -> Iterator[Subdomain]:
        if not raw.succeeded:
            return
        with raw.log_path.open() as handle:
            for line in handle:
                name = line.strip().lower()
                # assetfinder occasionally passes through cert-subject noise (e.g. an
                # email-like string) verbatim — filter to well-formed hostnames only.
                if name and is_valid_hostname(name):
                    yield Subdomain(name=name, source_plugins={self.name})

    def report(self, parsed: Iterable[Subdomain], ctx: ScanContext) -> int:
        in_scope = filter_in_scope_subdomains(parsed, ctx.target.scope)
        return ctx.repos.subdomains.upsert_many(in_scope)
