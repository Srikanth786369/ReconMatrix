"""Tests for the central URL/response validation engine."""

from __future__ import annotations

import pytest

from reconmatrix.application.services import url_validation as uv
from reconmatrix.application.services.url_validation import Liveness


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        (200, Liveness.ALIVE),
        (201, Liveness.ALIVE),
        (202, Liveness.ALIVE),
        (204, Liveness.ALIVE),
        (405, Liveness.ALIVE),  # method not allowed but the endpoint exists
        (301, Liveness.REDIRECT),
        (302, Liveness.REDIRECT),
        (308, Liveness.REDIRECT),
        (401, Liveness.UNAUTHORIZED),
        (403, Liveness.FORBIDDEN),
        (404, Liveness.DEAD),
        (410, Liveness.DEAD),
        (500, Liveness.DEAD),
        (502, Liveness.DEAD),
        (503, Liveness.DEAD),
        (None, Liveness.UNKNOWN),
    ],
)
def test_classify_liveness(status: int | None, expected: Liveness) -> None:
    assert uv.classify_liveness(status) is expected


def test_keep_in_inventory_excludes_only_dead() -> None:
    # item 5: exclude 404/410/5xx; keep alive/unauth/forbidden/redirect/unknown.
    assert uv.keep_in_inventory(200) is True
    assert uv.keep_in_inventory(401) is True
    assert uv.keep_in_inventory(403) is True
    assert uv.keep_in_inventory(301) is True
    assert uv.keep_in_inventory(None) is True  # unknown stays (may be alive)
    assert uv.keep_in_inventory(404) is False
    assert uv.keep_in_inventory(410) is False
    assert uv.keep_in_inventory(503) is False


def test_is_alive_status_and_tristate() -> None:
    assert uv.is_alive_status(200) is True
    assert uv.is_alive_status(404) is False
    assert uv.liveness_is_alive(200) is True
    assert uv.liveness_is_alive(403) is True  # present though forbidden
    assert uv.liveness_is_alive(404) is False
    assert uv.liveness_is_alive(None) is None


def test_soft_404_body_detection() -> None:
    assert uv.looks_like_soft_404("Cannot GET /backup.sql") is True
    assert uv.looks_like_soft_404("<h1>404 - Page Not Found</h1>") is True
    assert uv.looks_like_soft_404("Error: 404") is True
    assert uv.looks_like_soft_404("INSERT INTO users VALUES (1,'a');") is False
    assert uv.looks_like_soft_404("") is False
    assert uv.looks_like_soft_404(None) is False


def test_app_shell_content_type() -> None:
    assert uv.looks_like_app_shell("text/html; charset=utf-8") is True
    assert uv.looks_like_app_shell("application/sql") is False
    assert uv.looks_like_app_shell(None) is False


def test_confirms_real_file_rejects_html_catchall() -> None:
    # The classic fake: backup.sql returns 200 text/html (the SPA shell) → NOT a file.
    assert uv.confirms_real_file(200, "text/html") is False
    # A real SQL dump served as text/plain or application/sql → confirmed.
    assert uv.confirms_real_file(200, "application/sql") is True
    assert uv.confirms_real_file(200, "text/plain") is True


def test_confirms_real_file_rejects_soft_404_body() -> None:
    assert uv.confirms_real_file(200, "text/plain", "Cannot GET /db.sql") is False
    assert uv.confirms_real_file(200, "application/octet-stream", "PK\x03\x04binary") is True


def test_confirms_real_file_status_rules() -> None:
    assert uv.confirms_real_file(404, "application/sql") is False  # dead
    assert uv.confirms_real_file(None, "application/sql") is False  # unprobed
    assert uv.confirms_real_file(301, "application/sql") is False  # redirect, not the file
    # Access denied never confirms an exposure (it stays a candidate, see finding_verdict).
    assert uv.confirms_real_file(401, "text/plain") is False
    assert uv.confirms_real_file(403, "text/plain") is False


def test_finding_verdict_reasons() -> None:
    assert uv.finding_verdict("backup_file", 200, "application/sql")[0] == uv.CONFIRMED
    assert uv.finding_verdict("backup_file", 200, "text/html") == (
        uv.CANDIDATE, "HTTP 200 returned the HTML app shell (soft 404), not the file")
    assert uv.finding_verdict("admin_panel", 403, "text/html") == (
        uv.CANDIDATE, "HTTP 403 — access denied, nothing exposed")
    assert uv.finding_verdict("admin_panel", 401, None)[1].startswith("HTTP 401")
    assert uv.finding_verdict("admin_panel", 404, None)[1] == "HTTP 404 — not present"
    assert uv.finding_verdict("admin_panel", None, None)[1].startswith("not probed")
    assert uv.finding_verdict("cloud_storage_bucket", 403, "application/xml")[0] == uv.CANDIDATE


def test_file_existence_finding_set() -> None:
    assert "backup_file" in uv.FILE_EXISTENCE_FINDINGS
    assert "env_exposure" in uv.FILE_EXISTENCE_FINDINGS
    assert "admin_panel" not in uv.FILE_EXISTENCE_FINDINGS


def test_confirms_public_resource_only_live_readable() -> None:
    # item 4/5: only a live 2xx serving real content confirms a public resource.
    assert uv.confirms_public_resource(200, "application/xml") is True
    assert uv.confirms_public_resource(206, "application/octet-stream") is True
    # A 403/404/dead/redirect/unprobed bucket is NOT public — never High.
    assert uv.confirms_public_resource(403, "application/xml") is False
    assert uv.confirms_public_resource(404, "application/xml") is False
    assert uv.confirms_public_resource(301, "application/xml") is False
    assert uv.confirms_public_resource(503, "text/html") is False
    assert uv.confirms_public_resource(None, "application/xml") is False
    # A 200 that is really the HTML app-shell catch-all is not a real public bucket.
    assert uv.confirms_public_resource(200, "text/html") is False


def test_public_resource_finding_set() -> None:
    assert "cloud_storage_bucket" in uv.PUBLIC_RESOURCE_FINDINGS
    assert "backup_file" not in uv.PUBLIC_RESOURCE_FINDINGS
