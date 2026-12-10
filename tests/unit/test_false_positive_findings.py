"""Report-time false-positive elimination for filename-only file-existence findings."""

from __future__ import annotations

from reconmatrix.reporting.aggregations import filter_false_positive_findings, partition_findings


def _finding(ftype: str, url: str | None, source: str = "interesting-finding-detector") -> dict:
    return {
        "finding_type": ftype,
        "url": url,
        "evidence": url or "",
        "note": None,
        "source_plugin": source,
    }


def test_drops_backup_that_is_really_the_html_app_shell() -> None:
    # backup.sql returns 200 text/html (the SPA catch-all "Cannot GET") — not a real file.
    findings = [_finding("backup_file", "https://x.com/backup.sql")]
    urls = [
        {
            "normalized_url": "https://x.com/backup.sql",
            "raw_url": "https://x.com/backup.sql",
            "status_code": 200,
            "content_type": "text/html",
        }
    ]
    assert filter_false_positive_findings(findings, urls) == []


def test_keeps_real_backup_file() -> None:
    findings = [_finding("backup_file", "https://x.com/db.sql")]
    urls = [
        {
            "normalized_url": "https://x.com/db.sql",
            "raw_url": "https://x.com/db.sql",
            "status_code": 200,
            "content_type": "application/sql",
        }
    ]
    assert len(filter_false_positive_findings(findings, urls)) == 1


def test_drops_dead_404_env_file() -> None:
    findings = [_finding("env_exposure", "https://x.com/.env")]
    urls = [
        {
            "normalized_url": "https://x.com/.env",
            "raw_url": "https://x.com/.env",
            "status_code": 404,
            "content_type": "text/html",
        }
    ]
    assert filter_false_positive_findings(findings, urls) == []


def test_drops_unprobed_filename_only_finding() -> None:
    # No probe data at all → cannot confirm the file exists → drop (no filename-only report).
    findings = [_finding("backup_file", "https://x.com/dump.sql")]
    assert filter_false_positive_findings(findings, []) == []


def test_keeps_validated_source_findings() -> None:
    # sensitive-files already validated the body; keep even without a re-check.
    findings = [_finding("env_exposure", "https://x.com/.env", source="sensitive-files")]
    assert len(filter_false_positive_findings(findings, [])) == 1


def test_unprobed_reachability_claims_are_candidates_not_findings() -> None:
    # A URL pattern alone (/admin, /login) never establishes a finding: without a probe the
    # claim stays an unvalidated candidate, carrying the reason, and is never scored.
    findings = [
        _finding("admin_panel", "https://x.com/admin"),
        _finding("login_page", "https://x.com/login"),
    ]
    confirmed, candidates = partition_findings(findings, [])
    assert confirmed == []
    assert [c["validation"] for c in candidates] == ["candidate", "candidate"]
    assert all("not probed" in c["validation_reason"] for c in candidates)


def test_reachable_admin_panel_is_confirmed_but_403_and_redirect_are_not() -> None:
    def probe(status: int) -> list[dict]:
        return [
            {
                "normalized_url": "https://x.com/admin",
                "raw_url": "https://x.com/admin",
                "status_code": status,
                "content_type": "text/html",
            }
        ]

    finding = [_finding("admin_panel", "https://x.com/admin")]
    confirmed, _ = partition_findings(finding, probe(200))
    assert confirmed and confirmed[0]["validation"] == "confirmed"
    for status in (302, 401, 403, 404):
        confirmed, candidates = partition_findings(finding, probe(status))
        assert confirmed == [], status
        assert str(status) in candidates[0]["validation_reason"]


def test_keeps_finding_without_url() -> None:
    # Secret-derived config exposure has no URL to validate.
    findings = [_finding("config_exposure", None, source="secret-scanner")]
    assert len(filter_false_positive_findings(findings, [])) == 1


def test_forbidden_git_dir_is_a_candidate_not_an_exposure() -> None:
    # A 403 on /.git/config proves access is denied, not that anything is exposed: it stays
    # a candidate (reported for manual review), never a scored Git-exposure finding.
    findings = [_finding("git_exposure", "https://x.com/.git/config")]
    urls = [
        {
            "normalized_url": "https://x.com/.git/config",
            "raw_url": "https://x.com/.git/config",
            "status_code": 403,
            "content_type": "text/html",
        }
    ]
    confirmed, candidates = partition_findings(findings, urls)
    assert confirmed == []
    assert candidates[0]["validation_reason"].startswith("HTTP 403")


def test_plugin_recorded_status_is_used_when_url_was_never_probed() -> None:
    # A finding whose URL never entered the URL inventory is validated against the status
    # its producing plugin observed instead of being treated as unprobed.
    finding = {**_finding("admin_panel", "https://x.com/admin"), "status_code": 200}
    confirmed, candidates = partition_findings([finding], [])
    assert len(confirmed) == 1 and candidates == []


# --- Cloud-storage validation (items 4, 5): a bucket URL match is not a High finding -----
def _bucket_url(status: int, ctype: str) -> list[dict]:
    return [
        {
            "normalized_url": "https://acme-assets.s3.amazonaws.com/",
            "raw_url": "https://acme-assets.s3.amazonaws.com/",
            "status_code": status,
            "content_type": ctype,
        }
    ]


def test_drops_403_cloud_bucket_from_url_match() -> None:
    # A private (403) bucket found by mere URL match must never be reported (never High).
    findings = [_finding("cloud_storage_bucket", "https://acme-assets.s3.amazonaws.com/")]
    assert filter_false_positive_findings(findings, _bucket_url(403, "application/xml")) == []


def test_drops_404_and_dead_cloud_bucket() -> None:
    findings = [_finding("cloud_storage_bucket", "https://acme-assets.s3.amazonaws.com/")]
    assert filter_false_positive_findings(findings, _bucket_url(404, "application/xml")) == []
    assert filter_false_positive_findings(findings, _bucket_url(503, "text/html")) == []


def test_drops_unprobed_cloud_bucket() -> None:
    findings = [_finding("cloud_storage_bucket", "https://acme-assets.s3.amazonaws.com/")]
    assert filter_false_positive_findings(findings, []) == []


def test_drops_cloud_bucket_app_shell_200() -> None:
    # A 200 that is the site's HTML shell (SPA catch-all) is not a real public bucket.
    findings = [_finding("cloud_storage_bucket", "https://acme-assets.s3.amazonaws.com/")]
    assert filter_false_positive_findings(findings, _bucket_url(200, "text/html")) == []


def test_keeps_public_readable_cloud_bucket() -> None:
    # A live 200 serving real content (bucket listing XML) is a genuine public exposure.
    findings = [_finding("cloud_storage_bucket", "https://acme-assets.s3.amazonaws.com/")]
    assert len(filter_false_positive_findings(findings, _bucket_url(200, "application/xml"))) == 1


def test_keeps_cloud_bucket_from_validated_plugin() -> None:
    # The dedicated cloud-buckets plugin already confirmed public access — never re-dropped.
    findings = [
        _finding("cloud_storage_bucket", "https://acme-assets.s3.amazonaws.com/", "cloud-buckets")
    ]
    assert len(filter_false_positive_findings(findings, [])) == 1
