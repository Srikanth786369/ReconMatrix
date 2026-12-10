"""The shared probe index is honored by the report consumers (perf optimization)."""

from __future__ import annotations

from reconmatrix.reporting import aggregations as agg


def test_build_probe_index_maps_both_url_forms() -> None:
    urls = [{"normalized_url": "https://x/a", "raw_url": "https://x/a?z=1",
             "status_code": 200, "content_type": "text/html"}]
    idx = agg.build_probe_index(urls)
    assert idx["https://x/a"] == (200, "text/html")
    assert idx["https://x/a?z=1"] == (200, "text/html")


def test_api_inventory_uses_supplied_probe_index() -> None:
    # A supplied index is used verbatim — no rebuild from urls. Claim the endpoint is live
    # via the index while passing no urls, and the row must reflect that liveness.
    classified = {"api": ["https://x/api/v1/users"]}
    idx = {"https://x/api/v1/users": (200, "application/json")}
    rows = agg.api_inventory(classified, urls=[], probe_index=idx)
    row = next(r for r in rows if r["endpoint"] == "https://x/api/v1/users")
    assert row["status_code"] == 200
    assert row["liveness"] != "unknown"


def test_js_inventory_uses_supplied_probe_index() -> None:
    urls = [{"normalized_url": "https://x/app.js", "raw_url": "https://x/app.js",
             "path": "/app.js", "status_code": 200, "content_type": "application/javascript"}]
    endpoints = [{"source_url": "https://x/app.js", "category": "rest_api",
                  "endpoint": "/api/thing"}]
    idx = {"https://x/api/thing": (200, "application/json")}
    rows = agg.javascript_file_inventory(urls, endpoints, probe_index=idx)
    ep = rows[0]["endpoints"][0]
    assert ep["status_code"] == 200
