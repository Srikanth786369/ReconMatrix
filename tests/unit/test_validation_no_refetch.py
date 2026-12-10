"""Performance guarantee (item 14): URL validation reuses the probe metadata already stored
in the DB — the report never re-fetches a URL just to decide if it's alive, so no URL is
validated (fetched) twice. These aggregations are pure functions over dicts; if any of them
tried to touch the network, patching the shared HTTP client to explode would surface it."""

from __future__ import annotations

import pytest

from reconmatrix.application.services import http_client
from reconmatrix.reporting import aggregations as agg


@pytest.fixture(autouse=True)
def _forbid_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def _boom(*_a: object, **_k: object) -> object:
        raise AssertionError("validation must not perform any HTTP fetch")

    monkeypatch.setattr(http_client, "fetch", _boom)
    monkeypatch.setattr(http_client, "fetch_text", _boom)
    monkeypatch.setattr(http_client, "_do_fetch", _boom)


_URLS = [
    {"normalized_url": "https://x/backup.sql", "raw_url": "https://x/backup.sql",
     "path": "/backup.sql", "status_code": 200, "content_type": "text/html"},
    {"normalized_url": "https://x/api/live", "raw_url": "https://x/api/live",
     "path": "/api/live", "status_code": 200, "content_type": "application/json"},
    {"normalized_url": "https://x/app.js", "raw_url": "https://x/app.js",
     "path": "/app.js", "status_code": 200, "content_type": "application/javascript"},
]


def test_fp_filter_uses_stored_probe_data_only() -> None:
    findings = [
        {"finding_type": "backup_file", "url": "https://x/backup.sql", "evidence": "",
         "source_plugin": "interesting-finding-detector"}
    ]
    # Decided purely from the stored status/content-type — no fetch.
    assert agg.filter_false_positive_findings(findings, _URLS) == []


def test_api_inventory_liveness_uses_stored_probe_data_only() -> None:
    inv = agg.api_inventory({"rest": ["https://x/api/live"]}, [], _URLS)
    assert inv and inv[0]["liveness"] == "alive"


def test_js_inventory_liveness_uses_stored_probe_data_only() -> None:
    endpoints = [{"source_url": "https://x/app.js", "endpoint": "/api/live",
                  "category": "rest_api"}]
    inv = agg.javascript_file_inventory(_URLS, endpoints)
    assert inv  # built entirely from stored probe metadata, no network
