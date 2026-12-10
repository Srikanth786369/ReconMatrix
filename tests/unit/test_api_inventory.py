"""Phase 13.7 API discovery consolidation: the report-time inventory that merges the URL
classifier and JavaScript-extracted endpoints into one deduplicated API surface."""

from __future__ import annotations

from reconmatrix.reporting import aggregations as agg


def test_infer_api_auth() -> None:
    assert agg._infer_api_auth("https://x/api/login") == "auth"
    assert agg._infer_api_auth("https://x/oauth/token") == "auth"
    assert agg._infer_api_auth("https://x/api/v1/users") == "unknown"


def test_api_inventory_merges_sources_dedups_and_scores() -> None:
    classified = {
        "swagger": ["https://x/swagger.json"],
        "graphql": ["https://x/graphql"],
        "rest": ["https://x/api/v1/users", "https://x/api/login"],
        "api": [],
    }
    js_endpoints = [
        {"category": "rest_api", "endpoint": "/api/v2/orders", "source_url": "https://x/app.js"},
        {"category": "graphql", "endpoint": "https://x/graphql", "source_url": "https://x/app.js"},
        {"category": "internal_endpoint", "endpoint": "/home", "source_url": "https://x/app.js"},
    ]
    urls = [{"normalized_url": "https://x/api/v1/users", "query_keys": ["page", "limit"]}]
    inv = agg.api_inventory(classified, js_endpoints, urls)

    endpoints = {r["endpoint"]: r for r in inv}
    # non-API JS endpoint excluded; everything else present, deduped
    assert "/home" not in endpoints
    assert set(endpoints) == {
        "https://x/swagger.json",
        "https://x/graphql",
        "https://x/api/v1/users",
        "https://x/api/login",
        "/api/v2/orders",
    }
    # highest-confidence source wins the ordering
    assert inv[0]["endpoint"] == "https://x/swagger.json"
    assert inv[0]["type"] == "OpenAPI/Swagger"
    # graphql seen by both the URL classifier and JS → both sources, POST method
    gql = endpoints["https://x/graphql"]
    assert gql["method"] == "POST" and gql["type"] == "GraphQL"
    assert gql["source"] == "javascript, url-classifier"
    # params pulled from the URL row; auth inferred from the path
    assert endpoints["https://x/api/v1/users"]["params"] == ["page", "limit"]
    assert endpoints["https://x/api/login"]["auth"] == "auth"


def test_api_inventory_empty_inputs() -> None:
    assert agg.api_inventory({}, [], []) == []


def test_api_inventory_attaches_liveness_and_drops_dead() -> None:
    classified = {"rest": ["https://x/api/alive", "https://x/api/dead", "https://x/api/authed"]}
    urls = [
        {"normalized_url": "https://x/api/alive", "status_code": 200},
        {"normalized_url": "https://x/api/dead", "status_code": 404},
        {"normalized_url": "https://x/api/authed", "status_code": 401},
    ]
    inv = agg.api_inventory(classified, [], urls)
    endpoints = {r["endpoint"]: r for r in inv}
    # dead 404 endpoint excluded by default (item 5)
    assert "https://x/api/dead" not in endpoints
    assert endpoints["https://x/api/alive"]["liveness"] == "alive"
    assert endpoints["https://x/api/alive"]["status_code"] == 200
    assert endpoints["https://x/api/authed"]["liveness"] == "unauthorized"


def test_api_inventory_include_dead_keeps_everything() -> None:
    classified = {"rest": ["https://x/api/dead"]}
    urls = [{"normalized_url": "https://x/api/dead", "status_code": 404}]
    inv = agg.api_inventory(classified, [], urls, include_dead=True)
    assert len(inv) == 1
    assert inv[0]["liveness"] == "dead"
