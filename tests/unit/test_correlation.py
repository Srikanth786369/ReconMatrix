"""Cross-plugin asset correlation graph: relationships come from evidence, never from a
shared CDN/provider, and the output is deterministic."""

from __future__ import annotations

from reconmatrix.reporting.correlation import build_correlation_graph


def _data() -> dict:
    return {
        "scope_root_domains": ["example.com"],
        "subdomains": [{"name": "www.example.com"}, {"name": "api.example.com"}],
        "dns_records": {
            "www.example.com": [
                {"record_type": "A", "value": "1.2.3.4"},
                {"record_type": "CNAME", "value": "api.example.com"},
            ],
            "api.example.com": [{"record_type": "A", "value": "1.2.3.4"}],
        },
        "hosts": [{"url": "https://www.example.com", "ip_address": "1.2.3.4", "is_live": True}],
        "urls": [
            {"normalized_url": "https://www.example.com/app.js", "source_plugins": ["katana"]},
            {"normalized_url": "https://api.example.com/v1/users", "source_plugins": ["gau"]},
        ],
        "javascript_endpoints": [
            {"source_url": "https://www.example.com/app.js", "endpoint": "/v1/users",
             "category": "rest_api"},
        ],
        "api_endpoints_discovered": [
            {"endpoint": "https://api.example.com/v1/pets", "method": "GET", "api_type": "OpenAPI",
             "source_url": "https://api.example.com/openapi.json", "source": "crawler:openapi"},
        ],
        "findings": [
            {"finding_type": "git_exposure", "url": "https://www.example.com/.git/config",
             "validation": "confirmed", "validation_reason": "HTTP 200",
             "source_plugin": "sensitive-files"},
        ],
        "cloud_assets": [
            {"provider": "aws", "asset_type": "bucket", "url": "https://x.s3.amazonaws.com/",
             "identifier": "x"},
        ],
    }


def test_graph_builds_expected_relationships() -> None:
    graph = build_correlation_graph(_data())
    edges = {(e["source"], e["relation"], e["target"]) for e in graph["edges"]}
    assert ("domain:example.com", "has_subdomain", "subdomain:www.example.com") in edges
    assert ("subdomain:www.example.com", "resolves_to", "ip:1.2.3.4") in edges
    assert ("subdomain:www.example.com", "cname_to", "subdomain:api.example.com") in edges
    assert ("subdomain:www.example.com", "serves", "host:https://www.example.com") in edges
    assert ("host:https://www.example.com", "hosted_on", "ip:1.2.3.4") in edges
    assert ("subdomain:www.example.com", "hosts", "url:https://www.example.com/app.js") in edges
    assert ("js_file:https://www.example.com/app.js", "extracted_from",
            "api_endpoint:/v1/users") in edges
    assert ("url:https://api.example.com/openapi.json", "documents",
            "api_endpoint:https://api.example.com/v1/pets") in edges
    # finding affects the asset
    assert any(r == "affects" for _s, r, _t in edges)


def test_edges_carry_evidence_and_source() -> None:
    graph = build_correlation_graph(_data())
    for edge in graph["edges"]:
        assert edge["evidence"] and edge["via"]
    assert graph["relation_counts"]["resolves_to"] >= 1


def test_no_edge_from_shared_provider_alone() -> None:
    # Two unrelated hosts on the same cloud provider must NOT be linked to each other.
    data = {
        "scope_root_domains": ["example.com"],
        "hosts": [
            {"url": "https://a.example.com", "ip_address": "1.1.1.1", "is_live": True},
            {"url": "https://b.example.com", "ip_address": "2.2.2.2", "is_live": True},
        ],
        "ips": [
            {"address": "1.1.1.1", "cloud_provider": "aws"},
            {"address": "2.2.2.2", "cloud_provider": "aws"},
        ],
    }
    graph = build_correlation_graph(data)
    edges = {(e["source"], e["relation"], e["target"]) for e in graph["edges"]}
    assert ("host:https://a.example.com", "hosted_on", "ip:1.1.1.1") in edges
    # no edge directly linking the two hosts or their IPs
    assert not any("a.example.com" in s and "b.example.com" in t for s, _r, t in edges)
    assert not any(s == "ip:1.1.1.1" and t == "ip:2.2.2.2" for s, _r, t in edges)


def test_graph_is_deterministic() -> None:
    assert build_correlation_graph(_data()) == build_correlation_graph(_data())


def test_empty_data_is_safe() -> None:
    graph = build_correlation_graph({})
    assert graph["nodes"] == [] and graph["edges"] == []
