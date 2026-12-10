"""Cloud storage bucket discovery — the CloudEnum equivalent (stage CLOUD_DISCOVERY).

Generates candidate bucket names by permuting the target apex and enumerated subdomain
labels with common environment/purpose affixes, then probes the object-storage endpoints
of AWS S3, Google Cloud Storage, Azure Blob, and DigitalOcean Spaces with a single
unauthenticated ``GET`` each. Existence and read/list exposure are inferred from the
response status/body — the plugin never writes, uploads, or deletes anything (recon
only, exactly like every other module).

No external binary: HTTP is done in-process via the stdlib with bounded concurrency and
capped body reads, mirroring the crt.sh and js-endpoints plugins (deliberately not the
``httpx`` PyPI package, whose name collides with the ProjectDiscovery ``httpx`` binary).
"""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import Callable, Iterable, Iterator, Sequence

from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.fanout import bounded_fanout
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.application.services import attribution, http_client
from reconmatrix.core.domain.cloud_asset import CloudAsset
from reconmatrix.core.domain.finding import InterestingFinding
from reconmatrix.core.enums import CloudProvider, FindingType, PipelineStage

_MAX_CONCURRENT_PROBES = 12
_PROBE_TIMEOUT_SECONDS = 8
_MAX_BODY_BYTES = 4096
_DEFAULT_MAX_CANDIDATES = 60
_DEFAULT_DEADLINE_SECONDS = 150
_DEFAULT_PROVIDERS: tuple[str, ...] = ("aws", "gcp", "azure", "digitalocean")
_DEFAULT_SPACES_REGIONS: tuple[str, ...] = ("nyc3", "ams3")

# Common bucket-name affixes. Applied as both suffix (``example-backup``) and, when
# non-empty, prefix (``backup-example``) to every base token.
_AFFIXES: tuple[str, ...] = (
    "",
    "-dev",
    "-development",
    "-prod",
    "-production",
    "-stage",
    "-staging",
    "-test",
    "-testing",
    "-qa",
    "-uat",
    "-backup",
    "-backups",
    "-bak",
    "-old",
    "-archive",
    "-assets",
    "-static",
    "-media",
    "-images",
    "-img",
    "-uploads",
    "-files",
    "-data",
    "-db",
    "-logs",
    "-public",
    "-private",
    "-internal",
    "-cdn",
    "-web",
    "-www",
    "-api",
    "-app",
    "-storage",
    "-store",
    "-s3",
    "-config",
    "-secret",
    "-secrets",
    "-download",
    "-downloads",
)

_INVALID_BUCKET_CHARS = re.compile(r"[^a-z0-9-]")
_MULTI_HYPHEN = re.compile(r"-+")

# A probe target: (provider_key, classifier_kind, url).
ProbeTarget = tuple[str, str, str]
# A classifier result: (exists, exposure, permissions, region).
ClassifyResult = tuple[bool, str, list[str], str | None]
# One probe outcome: (got_an_answer, discovered_asset_dict_or_None).
ProbeOutcome = tuple[bool, "dict[str, object] | None"]


# --------------------------------------------------------------------------------------
# Candidate generation (pure — unit-tested without network)
# --------------------------------------------------------------------------------------
def _normalize_bucket_name(name: str) -> str | None:
    cleaned = _MULTI_HYPHEN.sub("-", _INVALID_BUCKET_CHARS.sub("-", name.lower())).strip("-")
    if not 3 <= len(cleaned) <= 63:
        return None
    return cleaned


def _base_tokens(root_domains: Iterable[str], subdomains: Iterable[str]) -> list[str]:
    """Company/name tokens to permute: apex label + hyphen/joined domain forms, plus the
    first label of each enumerated subdomain (``assets`` from ``assets.example.com``)."""
    tokens: list[str] = []
    for domain in root_domains:
        clean = domain.lower().strip().rstrip(".")
        if not clean:
            continue
        tokens.append(clean.split(".")[0])
        tokens.append(clean.replace(".", "-"))
        tokens.append(clean.replace(".", ""))
    for sub in subdomains:
        first = sub.lower().strip().split(".")[0]
        if first and first != "www":
            tokens.append(first)
    seen: set[str] = set()
    ordered: list[str] = []
    for token in tokens:
        if token and token not in seen:
            seen.add(token)
            ordered.append(token)
    return ordered


def bucket_candidates(
    root_domains: Iterable[str], subdomains: Iterable[str], limit: int
) -> list[str]:
    """Deterministic, bounded list of candidate bucket names for the target.

    Affix-outer / token-inner ordering: every base token gets its bare form first, then
    each common affix is applied across *all* tokens before moving to the next affix — so
    a tight ``limit`` still covers subdomain-derived names (``assets``) rather than
    exhausting the budget on a single token's permutations.
    """
    tokens = _base_tokens(root_domains, subdomains)
    candidates: list[str] = []
    seen: set[str] = set()
    for affix in _AFFIXES:
        for token in tokens:
            forms = [f"{token}{affix}"]
            if affix:
                forms.append(f"{affix.lstrip('-')}-{token}")
            for form in forms:
                name = _normalize_bucket_name(form)
                if name and name not in seen:
                    seen.add(name)
                    candidates.append(name)
                    if len(candidates) >= limit:
                        return candidates
    return candidates


def _azure_account(name: str) -> str | None:
    """Azure storage-account names are 3-24 lowercase alphanumerics with no hyphens."""
    account = name.replace("-", "")
    if 3 <= len(account) <= 24 and account.isalnum():
        return account
    return None


def probe_targets(
    candidate: str, providers: Sequence[str], spaces_regions: Sequence[str]
) -> list[ProbeTarget]:
    """Object-storage endpoints to probe for one candidate across the enabled providers."""
    targets: list[ProbeTarget] = []
    if "aws" in providers:
        targets.append(("aws", "s3", f"https://{candidate}.s3.amazonaws.com/"))
    if "gcp" in providers:
        targets.append(("gcp", "s3", f"https://storage.googleapis.com/{candidate}/"))
    if "azure" in providers:
        account = _azure_account(candidate)
        if account:
            targets.append(
                ("azure", "azure", f"https://{account}.blob.core.windows.net/?comp=list")
            )
    if "digitalocean" in providers:
        for region in spaces_regions:
            targets.append(
                (
                    "digitalocean",
                    "s3",
                    f"https://{candidate}.{region}.digitaloceanspaces.com/",
                )
            )
    return targets


# --------------------------------------------------------------------------------------
# Response classification (pure — unit-tested without network)
# --------------------------------------------------------------------------------------
def classify_s3_like(status: int, headers: dict[str, str], body: str) -> ClassifyResult:
    """Classify an S3-compatible XML endpoint (AWS S3, GCS XML API, DO Spaces)."""
    region = headers.get("x-amz-bucket-region") or headers.get("x-amz-region")
    if status == 200 and "<ListBucketResult" in body:
        return True, "public", ["list", "read"], region
    if status in (301, 307) and region:
        # Wrong-region permanent redirect: the bucket exists; exposure is undetermined here.
        return True, "unknown", [], region
    if status in (401, 403):
        return True, "private", [], region
    if status == 200 and "AccessDenied" in body:
        return True, "private", [], region
    # 404 / NoSuchBucket / anything else: not a discovered bucket.
    return False, "unknown", [], region


def classify_azure(status: int, headers: dict[str, str], body: str) -> ClassifyResult:
    """Azure Blob: a resolvable account answers with *some* status; a 200 with an
    ``EnumerationResults`` body means anonymous container listing is enabled (public)."""
    if status == 200 and "EnumerationResults" in body:
        return True, "public", ["list", "read"], None
    if status and status != 404:
        return True, "private", [], None
    return False, "unknown", [], None


_CLASSIFIERS: dict[str, Callable[[int, dict[str, str], str], ClassifyResult]] = {
    "s3": classify_s3_like,
    "azure": classify_azure,
}


def _probe(url: str, timeout: float) -> tuple[int, dict[str, str], str] | None:
    """Single blocking GET. Returns ``(status, lowercased_headers, body)`` or ``None`` on
    a network error (host didn't resolve / connection failed), so callers can tell a real
    "no such bucket" answer from an outage."""
    response = http_client.fetch(url, timeout=timeout, max_bytes=_MAX_BODY_BYTES)
    if response is None:
        return None
    return response.status, response.headers, response.body


class CloudBucketDiscoveryPlugin(Plugin[CloudAsset]):
    name = "cloud-buckets"
    stage = PipelineStage.CLOUD_DISCOVERY
    requires_binary = None
    timeout_seconds = 20
    max_retries = 0

    def prepare(self, ctx: ScanContext) -> Command | None:
        if not self._enabled(ctx):
            return None
        if not self._candidates(ctx):
            return None
        return Command(plugin_name=self.name, argv=[])

    def _enabled(self, ctx: ScanContext) -> bool:
        cloud = getattr(ctx.config, "cloud", None)
        return bool(cloud.enabled) if cloud is not None else True

    def _candidates(self, ctx: ScanContext) -> list[str]:
        cloud = getattr(ctx.config, "cloud", None)
        limit = cloud.max_candidates if cloud is not None else _DEFAULT_MAX_CANDIDATES
        subdomains = [s.name for s in ctx.repos.subdomains.list_all()]
        return bucket_candidates(ctx.target.scope.root_domains, subdomains, limit)

    def _provider_config(self, ctx: ScanContext) -> tuple[tuple[str, ...], tuple[str, ...]]:
        cloud = getattr(ctx.config, "cloud", None)
        if cloud is not None:
            return tuple(cloud.providers), tuple(cloud.spaces_regions)
        return _DEFAULT_PROVIDERS, _DEFAULT_SPACES_REGIONS

    async def run(self, command: Command, ctx: ScanContext) -> RawOutput:
        candidates = self._candidates(ctx)
        providers, spaces_regions = self._provider_config(ctx)
        cloud = getattr(ctx.config, "cloud", None)
        probe_timeout = cloud.probe_timeout_seconds if cloud is not None else _PROBE_TIMEOUT_SECONDS
        concurrency = cloud.max_concurrent_probes if cloud is not None else _MAX_CONCURRENT_PROBES
        mult = ctx.config.mode_profile.timeout_multiplier if ctx.config else 1.0
        base_deadline = cloud.deadline_seconds if cloud is not None else _DEFAULT_DEADLINE_SECONDS
        deadline = base_deadline * mult if base_deadline > 0 else 0.0
        combined_log = ctx.workspace.raw_log_path(self.name)
        combined_log.parent.mkdir(parents=True, exist_ok=True)

        # Dedup probe specs by URL so a name never gets probed twice at the same endpoint.
        specs: list[tuple[str, ProbeTarget]] = []
        seen_urls: set[str] = set()
        for candidate in candidates:
            for target in probe_targets(candidate, providers, spaces_regions):
                if target[2] not in seen_urls:
                    seen_urls.add(target[2])
                    specs.append((candidate, target))

        async def _run_one(spec: tuple[str, ProbeTarget]) -> ProbeOutcome:
            candidate, (provider_key, kind, url) = spec
            # Per-probe ceiling bounds DNS + connect + read, which the socket timeout alone
            # does not (a blackholed hostname would otherwise hold a slot indefinitely).
            try:
                result = await asyncio.wait_for(
                    asyncio.to_thread(_probe, url, float(probe_timeout)),
                    timeout=probe_timeout + 2.0,
                )
            except TimeoutError:
                return False, None  # inconclusive — treated as no answer, never a finding
            if result is None:
                return False, None  # network error — did not get an answer
            status, headers, body = result
            exists, exposure, permissions, region = _CLASSIFIERS[kind](status, headers, body)
            if not exists:
                return True, None  # answered "no such bucket": a successful probe
            return True, {
                "provider": provider_key,
                "identifier": candidate,
                "url": url,
                "region": region,
                "exposure": exposure,
                "permissions": permissions,
                "status_code": status,
                "discovery_method": "name-permutation",
            }

        fanout = await bounded_fanout(
            specs, _run_one, concurrency=max(1, concurrency), budget_seconds=deadline
        )
        outcomes = fanout.results

        responded = sum(1 for answered, _ in outcomes if answered)
        line_count = 0
        with combined_log.open("w") as out:
            for _answered, asset in outcomes:
                if asset is None:
                    continue
                out.write(json.dumps(asset) + "\n")
                line_count += 1

        # A legitimate "no such bucket" 404 is a *successful* probe, so the run only fails
        # when probes were attempted but none got an answer (a total network outage). A
        # deadline that stopped early still keeps whatever answered — partial results.
        exit_code = 1 if outcomes and responded == 0 else 0
        raw = RawOutput(
            plugin_name=self.name,
            log_path=combined_log,
            exit_code=exit_code,
            duration_seconds=0.0,
            line_count=line_count,
        )
        note = fanout.note("bucket candidates")
        if note:
            raw.note = note
        return raw

    def parse(self, raw: RawOutput) -> Iterator[CloudAsset]:
        if not raw.log_path.exists():
            return
        with raw.log_path.open() as handle:
            for line in handle:
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    data = json.loads(stripped)
                except json.JSONDecodeError:
                    continue
                provider = data.get("provider")
                identifier = data.get("identifier")
                if not provider or not identifier:
                    continue
                try:
                    cloud_provider = CloudProvider(provider)
                except ValueError:
                    cloud_provider = CloudProvider.UNKNOWN
                yield CloudAsset(
                    provider=cloud_provider,
                    asset_type="bucket",
                    identifier=identifier,
                    url=data.get("url"),
                    region=data.get("region"),
                    exposure=data.get("exposure", "unknown"),
                    permissions=list(data.get("permissions") or []),
                    discovery_method=data.get("discovery_method", "name-permutation"),
                    status_code=data.get("status_code"),
                    source_plugin=self.name,
                )

    def report(self, parsed: Iterable[CloudAsset], ctx: ScanContext) -> int:
        org_tokens = _org_tokens(ctx)
        count = 0
        for asset in parsed:
            ctx.repos.cloud_assets.upsert(asset)
            # A public bucket is an interesting finding only when its name is attributable
            # to the target. Candidate generation permutes generic subdomain labels
            # (``checkout``, ``cms-media``, ``cdn-assets``), which collide with unrelated
            # third-party public buckets; elevating those to the findings feed is a false
            # positive. The raw asset is still stored above for the inventory.
            if asset.exposure == "public" and attribution.is_attributable(
                asset.identifier, org_tokens
            ):
                perms = f" ({', '.join(asset.permissions)})" if asset.permissions else ""
                ctx.repos.findings.add(
                    InterestingFinding(
                        finding_type=FindingType.CLOUD_STORAGE_BUCKET,
                        url=asset.url,
                        evidence=asset.url or asset.identifier,
                        note=f"public {asset.provider.value} bucket{perms}",
                        source_plugin=self.name,
                    )
                )
            count += 1
        return count


def _org_tokens(ctx: ScanContext) -> frozenset[str]:
    """Distinctive name tokens for the target org, from its scope's apex domains — the same
    attribution rule the report layer applies (:mod:`application.services.attribution`)."""
    target = getattr(ctx, "target", None)
    scope = getattr(target, "scope", None)
    return attribution.org_tokens(getattr(scope, "root_domains", ()) or ())
