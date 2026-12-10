"""Phase B — cleaner JS endpoint extraction: skip vendor/bundler internals, reject
minified-variable/random-token routes, and recognise WebSocket endpoints.
"""

from __future__ import annotations

from reconmatrix.application.services.ingest_filter import is_meaningful_endpoint
from reconmatrix.application.services.js_fingerprint import is_vendor_script
from reconmatrix.plugins.javascript.js_endpoints import JsEndpointsPlugin


def _cats(source_url: str, body: str) -> dict[str, set[str]]:
    grouped: dict[str, set[str]] = {}
    for endpoint in JsEndpointsPlugin()._extract(source_url, body):
        grouped.setdefault(endpoint.category, set()).add(endpoint.endpoint)
    return grouped


def test_meaningful_endpoint_rejects_minified_and_random_tokens() -> None:
    assert is_meaningful_endpoint("/api/v1/users")
    assert is_meaningful_endpoint("/graphql")
    assert is_meaningful_endpoint("https://x/api/orders")
    assert is_meaningful_endpoint("wss://x/socket")
    # rejected: minified member access, one-char tokens, all-numeric, tool noise
    assert not is_meaningful_endpoint("/t.default")
    assert not is_meaningful_endpoint("/e.exports")
    assert not is_meaningful_endpoint("/n")
    assert not is_meaningful_endpoint("/12345")
    assert not is_meaningful_endpoint("module.exports")


def test_is_vendor_script_recognises_libraries_and_runtimes() -> None:
    assert is_vendor_script("https://x/js/jquery-3.6.0.min.js")
    assert is_vendor_script("https://x/node_modules/core-js/index.js")
    assert is_vendor_script("https://x/static/chunk-vendors.abc.js")
    assert is_vendor_script("https://x/polyfills.9be.js")
    # a plain app bundle is NOT vendored — real endpoints may live here
    assert not is_vendor_script("https://x/static/app.min.js")
    assert not is_vendor_script("https://x/main.4f2a.js")


def test_extract_skips_routes_in_vendor_bundle_but_keeps_secrets() -> None:
    # Split the fake Stripe key literal so it never appears contiguously on disk (secret
    # scanners / GitHub push protection); runtime value is unchanged.
    stripe_key = "sk_" + "live_abcdef0123456789ABCDEF"
    body = f"""
    fetch('/api/v1/internal');
    var t = require('core-js/modules/es.array');
    const key = "{stripe_key}";
    """
    cats = _cats("https://x/node_modules/core-js/bundle.min.js", body)
    # no application routes mined out of the library bundle …
    assert "fetch_call" not in cats
    assert "rest_api" not in cats
    assert "internal_endpoint" not in cats
    # … but a leaked secret is still reported — masked, never stored verbatim
    (stored,) = cats.get("stripe_key", set())
    assert stored.startswith("sk_l…EF (30) #")
    assert stripe_key not in stored


def test_credential_matches_are_masked_but_distinct() -> None:
    k1 = "sk_" + "live_aaaaaaaaaaaaaaaaaaaa11"
    k2 = "sk_" + "live_bbbbbbbbbbbbbbbbbbbb11"
    body = f'a="{k1}"; b="{k2}";'
    stored = _cats("https://x/app.js", body)["stripe_key"]
    assert len(stored) == 2  # same mask shape, different fingerprints
    assert not any("aaaaaaaa" in v or "bbbbbbbb" in v for v in stored)


def test_extract_keeps_real_routes_in_app_bundle() -> None:
    body = """
    fetch('/api/v1/users');
    axios.get('/api/v2/orders');
    const ws = new WebSocket('wss://x.example.com/live');
    var junk = t.default; var p = n.p + "/e.exports";
    """
    cats = _cats("https://x/static/app.min.js", body)
    assert "/api/v1/users" in cats.get("fetch_call", set())
    assert "/api/v2/orders" in cats.get("axios_call", set())
    assert "wss://x.example.com/live" in cats.get("websocket", set())
    # minified access noise never becomes an "endpoint"
    all_values = {v for values in cats.values() for v in values}
    assert "/e.exports" not in all_values
    assert "/t.default" not in all_values


def test_extract_recognises_websocket_url_literal() -> None:
    cats = _cats("https://x/app.js", "connect('wss://api.example.com/stream');")
    assert "wss://api.example.com/stream" in cats.get("websocket", set())
