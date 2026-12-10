"""Phase 13.2 JavaScript intelligence: extended endpoint extraction (imports/exports/
source maps/references) and the rich per-file inventory built at report time."""

from __future__ import annotations

from reconmatrix.plugins.javascript.js_endpoints import JsEndpointsPlugin
from reconmatrix.reporting import aggregations as agg


def test_js_extract_imports_exports_and_references() -> None:
    body = """
    import React from 'react';
    import { helper } from './util.js';
    const fs = require('fs');
    export const foo = 1;
    export default function bar() {}
    var asset = "vendor/lib.js";
    //# sourceMappingURL=app.min.js.map
    """
    endpoints = list(JsEndpointsPlugin()._extract("https://example.com/app.js", body))
    categories = {e.category for e in endpoints}
    assert "import" in categories
    assert "export" in categories
    assert "source_map" in categories
    assert "referenced_file" in categories
    imports = {e.endpoint for e in endpoints if e.category == "import"}
    assert "react" in imports
    exports = {e.endpoint for e in endpoints if e.category == "export"}
    assert "foo" in exports


def test_javascript_file_inventory_joins_metadata_and_endpoints() -> None:
    urls = [
        {
            "raw_url": "https://x/js/jquery-3.6.0.min.js",
            "normalized_url": "https://x/js/jquery-3.6.0.min.js",
            "path": "/js/jquery-3.6.0.min.js",
            "status_code": 200,
            "content_type": "application/javascript",
            "content_length": 30000,
            "content_hash": "abc123",
            "technologies": ["jQuery"],
            "source_plugins": ["katana"],
        },
        {"raw_url": "https://x/style.css", "path": "/style.css"},  # non-JS: ignored
    ]
    endpoints = [
        {"source_url": "https://x/js/jquery-3.6.0.min.js", "endpoint": "/api/v1/users",
         "category": "rest_api"},
        {"source_url": "https://x/js/jquery-3.6.0.min.js", "endpoint": "sk_live_xxx",
         "category": "stripe_key"},
        {"source_url": "https://x/js/jquery-3.6.0.min.js", "endpoint": "react",
         "category": "import"},
        {"source_url": "https://x/js/jquery-3.6.0.min.js", "endpoint": "foo",
         "category": "export"},
        {"source_url": "https://x/js/jquery-3.6.0.min.js", "endpoint": "app.js.map",
         "category": "source_map"},
    ]
    inventory = agg.javascript_file_inventory(urls, endpoints)
    assert len(inventory) == 1  # css ignored
    row = inventory[0]
    assert row["filename"] == "jquery-3.6.0.min.js"
    assert row["size"] == 30000
    assert row["hash"] == "abc123"
    assert row["status_code"] == 200
    assert row["technology"] == "jQuery"
    assert row["endpoint_count"] == 1
    assert row["secret_count"] == 1
    assert row["imports"] == ["react"]
    assert row["exports"] == ["foo"]
    assert "app.js.map" in row["references"]


def test_javascript_file_inventory_empty_when_no_js() -> None:
    urls = [{"path": "/index.html", "raw_url": "https://x/"}]
    assert agg.javascript_file_inventory(urls, []) == []


def test_js_endpoint_liveness_splits_dead_from_live() -> None:
    urls = [
        {
            "raw_url": "https://x/app.js",
            "normalized_url": "https://x/app.js",
            "path": "/app.js",
            "status_code": 200,
        },
        # These endpoints were themselves probed (also collected as URLs):
        {"raw_url": "https://x/api/live", "normalized_url": "https://x/api/live",
         "path": "/api/live", "status_code": 200},
        {"raw_url": "https://x/api/gone", "normalized_url": "https://x/api/gone",
         "path": "/api/gone", "status_code": 404},
    ]
    endpoints = [
        {"source_url": "https://x/app.js", "endpoint": "/api/live", "category": "rest_api"},
        {"source_url": "https://x/app.js", "endpoint": "/api/gone", "category": "rest_api"},
        {"source_url": "https://x/app.js", "endpoint": "/api/never-probed",
         "category": "rest_api"},
    ]
    inv = agg.javascript_file_inventory(urls, endpoints)
    js_row = next(r for r in inv if r["filename"] == "app.js")
    live = {e["endpoint"] for e in js_row["endpoints"]}
    dead = {e["endpoint"] for e in js_row["dead_endpoints"]}
    # dead 404 endpoint removed from the default list (item 6)
    assert "/api/gone" in dead
    assert "/api/gone" not in live
    # live + unprobed (unknown) stay shown
    assert "/api/live" in live
    assert "/api/never-probed" in live
    assert js_row["dead_endpoint_count"] == 1
