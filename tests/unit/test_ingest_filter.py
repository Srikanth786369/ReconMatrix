"""The ingestion hygiene seam (application/services/ingest_filter) — the single guard
every URL-collection plugin passes raw tool output through before it reaches the DB.
"""

from __future__ import annotations

import pytest

from reconmatrix.application.services.ingest_filter import (
    clean_url,
    iter_clean_urls,
    looks_like_tool_noise,
    urls_from_lines,
)
from reconmatrix.application.services.normalizer import normalize_url

# Lines that must never become a URL row — the noise classes objective 6 enumerates.
NOISE_LINES = [
    "",
    "   ",
    "[INF] crawled https://example.com successfully",
    "[WRN] rate limited, backing off",
    "time=2024-01-01T00:00:00Z level=error msg=\"boom\"",
    "warning: deprecated flag -o",
    "error: connection refused",
    "panic: runtime error: index out of range",
    "Traceback (most recent call last):",
    "    at Object.<anonymous> (/app/index.js:1:1)",
    "function(){return t.default}",
    "module.exports = require('core-js/modules/es.array.map.js')",
    "n.p+\"static/js/\"+({}[e]||e)+\".chunk.js\"",
    "() => import('./chunk-vendors.js')",
    "ftp://example.com/file.txt",
    "mailto:admin@example.com",
    "javascript:void(0)",
    "https://example.com/path with spaces",
    "/webpack/bootstrap",  # bare path, no host — not a collectable URL
]

# Lines that ARE real URLs and must survive — including the deliberate false-positive
# guard: a URL that merely *serves* a core-js/polyfill file is genuine attack surface.
VALID_LINES = [
    ("https://example.com/api/v1/users", "https://example.com/api/v1/users"),
    ("http://10.0.0.5:8080/admin", "http://10.0.0.5:8080/admin"),
    ("//cdn.example.com/app.js", "http://cdn.example.com/app.js"),
    (
        "https://cdn.example.com/node_modules/core-js/index.js",
        "https://cdn.example.com/node_modules/core-js/index.js",
    ),
    (
        "https://en.example.com/wiki/Example_(disambiguation)",
        "https://en.example.com/wiki/Example_(disambiguation)",
    ),
]


@pytest.mark.parametrize("line", NOISE_LINES)
def test_clean_url_rejects_noise(line: str) -> None:
    assert clean_url(line, "gau") is None


@pytest.mark.parametrize(("line", "expected"), VALID_LINES)
def test_clean_url_keeps_and_normalizes_real_urls(line: str, expected: str) -> None:
    url = clean_url(line, "gau")
    assert url is not None
    assert url.normalized_url == expected
    assert url.source_plugins == {"gau"}


def test_clean_url_keeps_core_js_serving_url_but_drops_the_fragment() -> None:
    # The exact false-positive a keyword blocklist would get wrong.
    assert clean_url("https://cdn.example.com/core-js/stable.js", "katana") is not None
    assert clean_url("require('core-js/stable')", "katana") is None


def test_urls_from_lines_streams_only_valid_rows() -> None:
    lines = [
        "https://a.example.com/",
        "[INF] done",
        "module.exports = 1",
        "https://b.example.com/x",
    ]
    normalized = [u.normalized_url for u in urls_from_lines(lines, "waybackurls")]
    assert normalized == ["https://a.example.com/", "https://b.example.com/x"]


@pytest.mark.parametrize(
    "text",
    [
        "",
        "   ",
        "[INF] scanning",
        "warning: x",
        "panic: boom",
        "  at foo (bar.js:1:2)",
        "module.exports = {}",
        "core-js/modules/es.promise",
        "() => fetchThing()",
        "return t.default",
    ],
)
def test_looks_like_tool_noise_flags_diagnostics_and_js_fragments(text: str) -> None:
    assert looks_like_tool_noise(text) is True


@pytest.mark.parametrize(
    "text",
    ["/api/v1/users", "/graphql", "/admin/login", "wss://example.com/socket", "/v2/orders"],
)
def test_looks_like_tool_noise_keeps_meaningful_endpoints(text: str) -> None:
    assert looks_like_tool_noise(text) is False


# --- URL de-mangling: entities, merges, junk-stripping (items 10, 11, 16) ---------------
def _norm(line: str) -> list[str]:
    return [u.normalized_url for u in iter_clean_urls(line, "gau")]


def test_splits_entity_merged_urls_never_merges() -> None:
    # The exact mandate example: an HTML-encoded quote glued two URLs into one row.
    line = "https://www.gladia.io/blog/&quot;https://uploads-ssl.webflow.com/asset.png"
    assert _norm(line) == [
        "https://www.gladia.io/blog",
        "https://uploads-ssl.webflow.com/asset.png",
    ]


def test_splits_raw_quote_merged_urls() -> None:
    line = 'https://a.example.com/blog/"https://b.example.com/x'
    assert _norm(line) == ["https://a.example.com/blog", "https://b.example.com/x"]


def test_splits_comma_separated_urls() -> None:
    assert _norm('https://a.example.com/x",https://b.example.com/y') == [
        "https://a.example.com/x",
        "https://b.example.com/y",
    ]


def test_decodes_html_entities() -> None:
    assert _norm("https://example.com/a&amp;b=1") == ["https://example.com/a&b=1"]
    assert _norm("https://example.com/path&#39;") == ["https://example.com/path"]
    assert _norm("https://example.com/p&#x27;") == ["https://example.com/p"]


def test_strips_trailing_and_leading_junk() -> None:
    assert _norm('"https://example.com/x"') == ["https://example.com/x"]
    assert _norm("https://example.com/x;") == ["https://example.com/x"]
    assert _norm("https://example.com/x,") == ["https://example.com/x"]
    assert _norm("<https://example.com/x>") == ["https://example.com/x"]


def test_preserves_balanced_parentheses_in_path() -> None:
    # A trailing ``)`` that closes a ``(`` in the path is part of the URL, not junk.
    url = "https://en.example.com/wiki/Example_(disambiguation)"
    assert _norm(url) == [url]


def test_does_not_split_embedded_redirect_parameter() -> None:
    # A scheme inside a query param is a legit single URL — never torn in two.
    url = "https://example.com/redirect?url=https://other.com/x"
    assert _norm(url) == [url]


def test_internal_space_url_still_rejected() -> None:
    # A single malformed URL with an internal space is not salvaged into a partial URL.
    assert _norm("https://example.com/path with spaces") == []


def test_does_not_corrupt_query_param_resembling_legacy_entity() -> None:
    # ``&sect=`` / ``&para=`` without a trailing ``;`` must NOT be decoded to §/¶ — the
    # param names survive intact (the normalizer sorts params and drops the empty pair).
    assert _norm("https://example.com/x?&sect=1&para=2") == [
        "https://example.com/x?para=2&sect=1"
    ]


def test_urls_from_lines_splits_merged_line_into_two_rows() -> None:
    lines = ["https://a.example.com/one&quot;https://b.example.com/two"]
    assert [u.normalized_url for u in urls_from_lines(lines, "waymore")] == [
        "https://a.example.com/one",
        "https://b.example.com/two",
    ]


def test_urls_from_lines_records_parser_failures_separately() -> None:
    failures: list[str] = []
    lines = [
        "https://a.example.com/ok",
        "[INF] just a log line",  # noise — not a parser failure
        "https:// broken url with spaces",  # looks like a URL but unparseable
    ]
    kept = [u.normalized_url for u in urls_from_lines(lines, "gau", failures=failures)]
    assert kept == ["https://a.example.com/ok"]
    assert failures == ["https:// broken url with spaces"]


def test_clean_url_returns_first_of_merged_pair() -> None:
    url = clean_url("https://a.example.com/x&quot;https://b.example.com/y", "gau")
    assert url is not None
    assert url.normalized_url == "https://a.example.com/x"


# --- Merged-URL splitting beyond literal delimiters (every row = exactly one URL) --------
@pytest.mark.parametrize(
    ("line", "expected"),
    [
        # glued with no delimiter at all
        ("https://example.com/ahttps://example.com/b",
         ["https://example.com/a", "https://example.com/b"]),
        # percent-encoded quote / angle bracket left in front of the next URL
        ("https://example.com/a%22https://example.com/b",
         ["https://example.com/a", "https://example.com/b"]),
        ("https://example.com/a%3Chttps://example.com/b",
         ["https://example.com/a", "https://example.com/b"]),
        ("https://example.com/a;https://example.com/b",
         ["https://example.com/a", "https://example.com/b"]),
        # HTML-entity and numeric-entity delimiters
        ("https://example.com/a&#34;https://example.com/b",
         ["https://example.com/a", "https://example.com/b"]),
        # query-string values that embed a URL are NOT split
        ("https://example.com/r?url=https://example.com/c",
         ["https://example.com/r?url=https://example.com/c"]),
        ("https://example.com/s?q=gethttps://x.example.com",
         ["https://example.com/s?q=gethttps://x.example.com"]),
        # legitimate punctuation survives
        ("https://en.wikipedia.org/wiki/Foo_(bar)", ["https://en.wikipedia.org/wiki/Foo_(bar)"]),
        # malformed candidates produce nothing
        ("https://exa mple.com/x", []),
        ("javascript:alert(1)", []),
    ],
)
def test_iter_clean_urls_splits_and_rejects(line: str, expected: list[str]) -> None:
    assert [u.normalized_url for u in iter_clean_urls(line, "gau")] == expected


def test_normalizer_keeps_embedded_scheme_slashes() -> None:
    assert normalize_url("https://e.com/proxy/https://x.com/y") == (
        "https://e.com/proxy/https://x.com/y"
    )
    assert normalize_url("https://e.com/a//b///c") == "https://e.com/a/b/c"
