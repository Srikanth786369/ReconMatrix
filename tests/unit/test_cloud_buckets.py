"""Cloud storage bucket discovery: candidate generation, response classification,
provider targeting, parse, repository dedup/merge, report + finding emission, and the
cloud aggregation. All pure/offline — no network (probing goes through asyncio.to_thread
in the plugin, exactly like crt.sh/js-endpoints, and is not exercised here).
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from reconmatrix.application.pipeline.stage import STAGE_DEPENDENCIES, validate_dag
from reconmatrix.application.plugins.result import RawOutput
from reconmatrix.application.services.enrichment import classify_provider
from reconmatrix.core.domain.cloud_asset import CloudAsset
from reconmatrix.core.domain.target import Target
from reconmatrix.core.enums import CloudProvider, PipelineStage
from reconmatrix.infrastructure.persistence.db import create_session_factory
from reconmatrix.infrastructure.persistence.repositories.bundle import RepositoryBundle
from reconmatrix.plugins.cloud.buckets import (
    CloudBucketDiscoveryPlugin,
    bucket_candidates,
    classify_azure,
    classify_s3_like,
    probe_targets,
)
from reconmatrix.reporting import aggregations as agg


def test_bucket_candidates_are_valid_bounded_and_deterministic() -> None:
    subs = ["assets.example.com", "www.example.com"]
    first = bucket_candidates(["example.com"], subs, 200)
    second = bucket_candidates(["example.com"], subs, 200)
    assert first == second  # deterministic
    assert len(first) <= 200  # bounded
    assert len(first) == len(set(first))  # deduped
    # every candidate is a syntactically valid bucket name
    for name in first:
        assert 3 <= len(name) <= 63
        assert all(c.islower() or c.isdigit() or c == "-" for c in name)
    # apex + subdomain-derived tokens and common affixes are all present; the noisy "www"
    # subdomain label is dropped
    assert "example" in first
    assert "assets" in first  # subdomain-derived token reached despite the budget
    assert "example-backup" in first
    assert "www" not in first


def test_bucket_candidates_cover_all_tokens_before_exhausting_budget() -> None:
    # affix-outer ordering: with a tight budget, subdomain tokens still get their bare form
    tight = bucket_candidates(["example.com"], ["assets.example.com"], 5)
    assert len(tight) == 5
    assert "example" in tight and "assets" in tight


def test_bucket_candidates_respects_limit() -> None:
    assert len(bucket_candidates(["example.com"], [], 5)) == 5


def test_probe_targets_filters_providers_and_builds_azure_account() -> None:
    targets = probe_targets("my-app", ["aws", "gcp", "azure", "digitalocean"], ["nyc3", "ams3"])
    urls = [url for _, _, url in targets]
    assert "https://my-app.s3.amazonaws.com/" in urls
    assert "https://storage.googleapis.com/my-app/" in urls
    # azure strips hyphens to form a valid 3-24 char account name
    assert "https://myapp.blob.core.windows.net/?comp=list" in urls
    assert "https://my-app.nyc3.digitaloceanspaces.com/" in urls
    assert "https://my-app.ams3.digitaloceanspaces.com/" in urls
    # disabled providers produce no targets
    assert probe_targets("my-app", ["gcp"], []) == [
        ("gcp", "s3", "https://storage.googleapis.com/my-app/")
    ]


def test_probe_targets_skips_azure_for_invalid_account_name() -> None:
    # a hyphen-stripped name over 24 chars can't be an azure account
    long_name = "a" * 30
    kinds = [provider for provider, _, _ in probe_targets(long_name, ["azure"], [])]
    assert "azure" not in kinds


def test_classify_s3_like_public_private_and_absent() -> None:
    public = classify_s3_like(200, {"x-amz-bucket-region": "us-east-1"}, "<ListBucketResult>")
    assert public == (True, "public", ["list", "read"], "us-east-1")
    assert classify_s3_like(403, {}, "") == (True, "private", [], None)
    assert classify_s3_like(404, {}, "<Error>NoSuchBucket</Error>") == (False, "unknown", [], None)
    exists, exposure, _, region = classify_s3_like(301, {"x-amz-bucket-region": "eu-west-1"}, "")
    assert (exists, exposure, region) == (True, "unknown", "eu-west-1")


def test_classify_azure_public_and_existing() -> None:
    public = classify_azure(200, {}, "<EnumerationResults>")
    assert public == (True, "public", ["list", "read"], None)
    assert classify_azure(403, {}, "") == (True, "private", [], None)
    assert classify_azure(404, {}, "") == (False, "unknown", [], None)


def test_parse_reads_jsonl_into_cloud_assets(tmp_path: Path) -> None:
    log = tmp_path / "cloud-buckets.log"
    log.write_text(
        json.dumps(
            {
                "provider": "aws",
                "identifier": "example-assets",
                "url": "https://example-assets.s3.amazonaws.com/",
                "region": "us-east-1",
                "exposure": "public",
                "permissions": ["list", "read"],
                "status_code": 200,
                "discovery_method": "name-permutation",
            }
        )
        + "\n"
    )
    raw = RawOutput("cloud-buckets", log, exit_code=0, duration_seconds=0.1, line_count=1)
    assets = list(CloudBucketDiscoveryPlugin().parse(raw))
    assert len(assets) == 1
    asset = assets[0]
    assert asset.provider is CloudProvider.AWS
    assert asset.asset_type == "bucket"
    assert asset.exposure == "public"
    assert asset.permissions == ["list", "read"]


def test_repo_upsert_merges_exposure_and_permissions(tmp_path: Path) -> None:
    repos = RepositoryBundle.create(create_session_factory(tmp_path / "t.db")(), "s")
    repos.scan.create("s", Target.from_string("example.com"))
    repos.cloud_assets.upsert(
        CloudAsset(
            provider=CloudProvider.AWS,
            asset_type="bucket",
            identifier="ex-data",
            exposure="private",
            permissions=["read"],
            source_plugin="cloud-buckets",
        )
    )
    repos.cloud_assets.upsert(
        CloudAsset(
            provider=CloudProvider.AWS,
            asset_type="bucket",
            identifier="ex-data",
            url="https://ex-data.s3.amazonaws.com/",
            exposure="public",
            permissions=["list"],
            source_plugin="cloud-buckets",
        )
    )
    repos.commit()
    stored = repos.cloud_assets.list_all()
    assert len(stored) == 1  # deduped
    assert stored[0].exposure == "public"  # public beats private
    assert set(stored[0].permissions) == {"read", "list"}  # unioned
    assert stored[0].url == "https://ex-data.s3.amazonaws.com/"  # backfilled


def test_report_persists_assets_and_flags_public_bucket(tmp_path: Path) -> None:
    repos = RepositoryBundle.create(create_session_factory(tmp_path / "t.db")(), "s")
    repos.scan.create("s", Target.from_string("example.com"))
    repos.commit()
    ctx = SimpleNamespace(repos=repos, target=Target.from_string("example.com"))
    assets = [
        # Public and attributable to the target (name contains the org token) → finding.
        CloudAsset(
            provider=CloudProvider.AWS,
            asset_type="bucket",
            identifier="example-backups",
            url="https://example-backups.s3.amazonaws.com/",
            exposure="public",
            permissions=["list", "read"],
            source_plugin="cloud-buckets",
        ),
        # Private → stored as inventory, never a finding.
        CloudAsset(
            provider=CloudProvider.GCP,
            asset_type="bucket",
            identifier="example-private",
            exposure="private",
            source_plugin="cloud-buckets",
        ),
        # Public but a generic name unrelated to the target (a third-party bucket a
        # subdomain-label permutation collided with) → stored, but NOT a finding.
        CloudAsset(
            provider=CloudProvider.GCP,
            asset_type="bucket",
            identifier="cms-media",
            url="https://storage.googleapis.com/cms-media/",
            exposure="public",
            permissions=["list", "read"],
            source_plugin="cloud-buckets",
        ),
    ]
    assert CloudBucketDiscoveryPlugin().report(assets, ctx) == 3
    stored = {a.identifier for a in repos.cloud_assets.list_all()}
    assert stored == {"example-backups", "example-private", "cms-media"}
    findings = repos.findings.list_all()
    assert len(findings) == 1  # only the public, target-attributable bucket
    assert findings[0].finding_type.value == "cloud_storage_bucket"
    assert findings[0].evidence == "https://example-backups.s3.amazonaws.com/"


def test_cloud_asset_report_merges_buckets_and_builds_inventory() -> None:
    ips = [
        {"address": "1.1.1.1", "cloud_provider": "aws", "is_cdn": True},
        {"address": "2.2.2.2", "cloud_provider": "aws", "is_cdn": False},
    ]
    findings = [{"finding_type": "cloud_storage_bucket", "evidence": "legacy/x", "note": None}]
    cloud_assets = [
        {
            "asset_type": "bucket",
            "provider": "aws",
            "identifier": "ex-assets",
            "url": "https://ex-assets.s3.amazonaws.com/",
            "exposure": "public",
            "permissions": ["list", "read"],
            "region": "us-east-1",
        }
    ]
    report = agg.cloud_asset_report(ips, findings, cloud_assets)
    # legacy backward-compat keys still present
    assert report["providers"][0]["provider"] == "aws"
    assert report["cdn_ip_count"] == 1
    # legacy finding bucket + new cloud_asset bucket both surface
    assert report["bucket_count"] == 2
    assert report["public_bucket_count"] == 1
    aws_row = next(r for r in report["provider_inventory"] if r["provider"] == "aws")
    assert aws_row["assets"] == 3  # 2 IPs + 1 bucket
    assert aws_row["cdn_ips"] == 1
    assert aws_row["origin_ips"] == 1
    assert aws_row["buckets"] == 1
    assert aws_row["exposure"] == "public"


def test_cloud_asset_report_backward_compatible_two_arg_call() -> None:
    report = agg.cloud_asset_report([], [{"finding_type": "cloud_storage_bucket", "evidence": "x"}])
    assert len(report["storage_buckets"]) == 1


def test_provider_inventory_exposure_is_none_not_emdash_when_no_buckets() -> None:
    # A provider with only IP assets has no bucket exposure to report — that must be a
    # clean None the UI renders as "No buckets", never the literal em-dash placeholder.
    ips = [{"address": "1.1.1.1", "cloud_provider": "aws", "is_cdn": True}]
    report = agg.cloud_asset_report(ips, [], [])
    aws = next(r for r in report["provider_inventory"] if r["provider"] == "aws")
    assert aws["exposure"] is None
    assert aws["exposure"] != "—"


def test_every_bucket_row_has_the_full_field_set() -> None:
    # Both sources (cloud_asset rows and legacy findings) yield the SAME complete shape so
    # the report never renders a blank cell — missing values are None → "Not Detected".
    cloud_assets = [
        {
            "asset_type": "bucket",
            "provider": "aws",
            "identifier": "ex-assets",
            "url": "https://ex-assets.s3.amazonaws.com/",
            "exposure": "public",
            "region": "us-east-1",
            "status_code": 200,
            "discovery_method": "name-permutation",
        }
    ]
    findings = [
        {"finding_type": "cloud_storage_bucket", "evidence": "https://legacy/x", "note": "n"}
    ]
    report = agg.cloud_asset_report([], findings, cloud_assets)
    required = {"url", "name", "provider", "region", "exposure", "status_code", "permissions"}
    for row in report["storage_buckets"]:
        assert required <= set(row), f"missing keys in {row}"
        assert row["url"]  # every row is clickable — never an empty URL cell
    rich = next(r for r in report["storage_buckets"] if r["provider"] == "aws")
    assert rich["region"] == "us-east-1" and rich["status_code"] == 200
    legacy = next(r for r in report["storage_buckets"] if r["url"] == "https://legacy/x")
    assert legacy["provider"] is None and legacy["region"] is None  # → "Not Detected" in UI


def test_cloud_asset_report_separates_unattributable_name_collisions() -> None:
    # Candidate generation permutes generic subdomain labels (``assets``, ``gift``) that
    # collide with buckets owned by unrelated third parties. Those must NOT be presented as
    # the target's attack surface: only buckets whose name is attributable to the org stay
    # in the primary inventory; the rest move to a clearly separate name-collision list and
    # never inflate the public-bucket headline.
    assets = [
        {
            "asset_type": "bucket", "provider": "aws", "identifier": "nuuvem",
            "url": "https://nuuvem.s3.amazonaws.com/", "exposure": "private",
        },
        {
            "asset_type": "bucket", "provider": "gcp", "identifier": "assets",
            "url": "https://storage.googleapis.com/assets/", "exposure": "public",
        },
        {
            "asset_type": "bucket", "provider": "aws", "identifier": "gift",
            "url": "https://gift.s3.amazonaws.com/", "exposure": "public",
        },
    ]
    report = agg.cloud_asset_report([], [], assets, org_tokens=frozenset({"nuuvem"}))

    assert {b["name"] for b in report["storage_buckets"]} == {"nuuvem"}
    assert report["bucket_count"] == 1
    assert report["public_bucket_count"] == 0  # the two "public" buckets are strangers'
    assert {b["name"] for b in report["unattributed_buckets"]} == {"assets", "gift"}
    assert report["unattributed_bucket_count"] == 2
    # Every row (both lists) carries the attributable flag.
    for row in report["storage_buckets"]:
        assert row["attributable"] is True
    for row in report["unattributed_buckets"]:
        assert row["attributable"] is False


def test_cloud_asset_report_findings_buckets_are_always_attributable() -> None:
    # The bucket plugin only ever emits a finding for an attributable public bucket, so a
    # finding-sourced bucket is attributable by construction even though the report layer
    # can't re-derive it from a bare identifier.
    findings = [{"finding_type": "cloud_storage_bucket", "evidence": "https://nuuvem-cdn/x"}]
    report = agg.cloud_asset_report([], findings, [], org_tokens=frozenset({"nuuvem"}))
    assert len(report["storage_buckets"]) == 1
    assert report["storage_buckets"][0]["attributable"] is True
    assert report["unattributed_buckets"] == []


def test_new_cloud_provider_keywords() -> None:
    assert classify_provider("Oracle Cloud")[0] is CloudProvider.ORACLE
    assert classify_provider("Alibaba Aliyun Computing")[0] is CloudProvider.ALIBABA
    assert classify_provider("Hetzner Online GmbH")[0] is CloudProvider.HETZNER
    assert classify_provider("Linode LLC")[0] is CloudProvider.LINODE


def test_cloud_discovery_stage_is_wired_into_the_dag() -> None:
    validate_dag()  # must not raise
    assert PipelineStage.CLOUD_DISCOVERY in STAGE_DEPENDENCIES
    assert PipelineStage.SUBDOMAIN_ENUM in STAGE_DEPENDENCIES[PipelineStage.CLOUD_DISCOVERY]
    assert PipelineStage.CLOUD_DISCOVERY in STAGE_DEPENDENCIES[PipelineStage.REPORT_GENERATION]


# --- run(): bounded concurrency, per-probe ceiling, overall deadline, partial results -----
def _run_ctx(tmp_path: Path):  # type: ignore[no-untyped-def]
    import asyncio

    from reconmatrix.application.plugins.base import ScanContext
    from reconmatrix.application.plugins.process_runner import ProcessRunner
    from reconmatrix.application.services.scope_matcher import ScopeMatcher
    from reconmatrix.core.domain.subdomain import Subdomain
    from reconmatrix.core.events import EventBus
    from reconmatrix.infrastructure.config.settings import Settings
    from reconmatrix.infrastructure.workspace.workspace import Workspace

    target = Target.from_string("example.com")
    workspace = Workspace.create(tmp_path / "ws", "example.com", "s")
    repos = RepositoryBundle.create(create_session_factory(workspace.db_path)(), "s")
    repos.scan.create("s", target)
    repos.urls.set_scope_filter(ScopeMatcher(target.scope).is_in_scope)
    repos.subdomains.upsert(Subdomain(name="assets.example.com", source_plugins={"x"}))
    repos.commit()
    ctx = ScanContext(
        scan_id="s", target=target, workspace=workspace, config=Settings(),
        repos=repos, process_runner=ProcessRunner(), event_bus=EventBus(),
    )
    return ctx, asyncio


def test_run_records_partial_results_when_deadline_hits(tmp_path, monkeypatch) -> None:
    import reconmatrix.plugins.cloud.buckets as buckets

    ctx, asyncio = _run_ctx(tmp_path)
    ctx.config.cloud.deadline_seconds = 1  # tiny overall budget
    ctx.config.cloud.max_candidates = 60
    ctx.config.cloud.max_concurrent_probes = 2

    calls = {"n": 0}

    def slow_probe(url: str, timeout: float):
        calls["n"] += 1
        import time as _t
        _t.sleep(0.2)  # each probe is slow; the deadline must stop new ones
        return 404, {}, "NoSuchBucket"  # answered, no bucket

    monkeypatch.setattr(buckets, "_probe", slow_probe)
    plugin = buckets.CloudBucketDiscoveryPlugin()
    raw = asyncio.run(plugin.run(buckets.Command(plugin_name="cloud-buckets", argv=[]), ctx))
    # The deadline stopped the run before probing every candidate.
    total_specs = len(plugin._candidates(ctx)) * 1  # at least aws per candidate
    assert calls["n"] < total_specs * 4
    assert raw.note is not None and "not scanned" in raw.note
    assert raw.exit_code == 0  # answered probes → success with partial results


def test_run_per_probe_timeout_does_not_hang(tmp_path, monkeypatch) -> None:
    import reconmatrix.plugins.cloud.buckets as buckets

    ctx, asyncio = _run_ctx(tmp_path)
    ctx.config.cloud.probe_timeout_seconds = 0.2
    ctx.config.cloud.deadline_seconds = 10
    ctx.config.cloud.max_candidates = 3
    ctx.config.cloud.providers = ["aws"]

    def hanging_probe(url: str, timeout: float):
        # A real blackholed host returns None when its socket timeout fires; model that.
        import time as _t
        _t.sleep(float(timeout))
        return None

    monkeypatch.setattr(buckets, "_probe", hanging_probe)
    plugin = buckets.CloudBucketDiscoveryPlugin()
    import time as _t
    start = _t.monotonic()
    raw = asyncio.run(plugin.run(buckets.Command(plugin_name="cloud-buckets", argv=[]), ctx))
    elapsed = _t.monotonic() - start
    # 3 probes at concurrency 16 run in parallel, each bounded by the per-probe ceiling, so
    # the whole run finishes in a few seconds — never stalls on the hung hosts.
    assert elapsed < 10, elapsed
    # No bucket confirmed (every probe was inconclusive → never a finding).
    assert list(plugin.parse(raw)) == []


def test_run_only_public_bucket_becomes_finding(tmp_path, monkeypatch) -> None:
    import reconmatrix.plugins.cloud.buckets as buckets

    ctx, asyncio = _run_ctx(tmp_path)
    ctx.config.cloud.max_candidates = 30  # enough to reach the subdomain-derived "assets"
    ctx.config.cloud.providers = ["aws"]

    def mixed_probe(url: str, timeout: float):
        if url.startswith("https://assets.s3"):
            return 200, {}, "<ListBucketResult><Name>assets</Name></ListBucketResult>"
        return 403, {}, "AccessDenied"  # private: exists but denied — never a finding

    monkeypatch.setattr(buckets, "_probe", mixed_probe)
    plugin = buckets.CloudBucketDiscoveryPlugin()
    raw = asyncio.run(plugin.run(buckets.Command(plugin_name="cloud-buckets", argv=[]), ctx))
    plugin.report(plugin.parse(raw), ctx)
    exposures = {a.exposure for a in ctx.repos.cloud_assets.list_all()}
    assert "public" in exposures and "private" in exposures
    findings = ctx.repos.findings.list_all()
    # 403 (access-denied) is never labelled a vulnerability; only the public listing is.
    assert all(f.finding_type.value == "cloud_storage_bucket" for f in findings)
    assert all("assets" in (f.url or "") for f in findings)
