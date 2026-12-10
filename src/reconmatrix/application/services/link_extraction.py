"""Content extractors for the recursive crawler — pure functions that turn one fetched
response into the child assets it references, each tagged with *why* it was discovered.

Deliberately dependency-light (regex + stdlib ``json``/``urllib``), so every extractor is
unit-testable with a string body and no network. The crawler layer applies scope,
deduplication, and budgets; these functions only find and absolutize references.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlsplit

# --- discovered references ---------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Link:
    url: str  # absolute
    reason: str  # how it was found: "html_href", "js_import", "sitemap_loc", …


@dataclass(frozen=True, slots=True)
class ApiEndpoint:
    endpoint: str  # absolute URL (spec server + path) where derivable, else the path
    method: str
    api_type: str  # "OpenAPI" | "Swagger" | "GraphQL" | "REST"
    source_url: str  # the document it came from
    parameters: tuple[str, ...] = ()
    auth_indicator: bool = False
    spec_version: str | None = None


# --- content-type helpers ----------------------------------------------------------------

_HTML_CT = ("text/html", "application/xhtml")
_JS_CT = ("javascript", "ecmascript", "text/jsx")
_JSON_CT = ("application/json", "+json", "application/graphql")
_XML_CT = ("xml", "application/rss", "application/atom")
_CSS_CT = ("text/css",)


def kind_for(content_type: str | None, url: str) -> str:
    """Classify a fetched asset into an extractor bucket from its content type, with the URL
    extension as a fallback (servers often mislabel .js/.json/.css as text/plain)."""
    ct = (content_type or "").lower()
    path = urlsplit(url).path.lower()
    if any(m in ct for m in _HTML_CT):
        return "html"
    if any(m in ct for m in _JSON_CT) or path.endswith((".json", ".map")):
        return "json"
    if any(m in ct for m in _JS_CT) or path.endswith((".js", ".mjs")):
        return "js"
    if any(m in ct for m in _XML_CT) or path.endswith((".xml", ".rss", ".atom")):
        return "xml"
    if any(m in ct for m in _CSS_CT) or path.endswith(".css"):
        return "css"
    return "other"


# --- HTML --------------------------------------------------------------------------------

# href/src on any element, plus form action and <link rel=canonical>. Captures the quoted
# value; scope + absolutization happen in the crawler.
_HTML_ATTR_RE = re.compile(
    r"""(?:href|src|action|data-src|data-url)\s*=\s*["']([^"'<>\s]{1,2048})["']""",
    re.IGNORECASE,
)
_META_REFRESH_RE = re.compile(
    r"""<meta[^>]+http-equiv\s*=\s*["']refresh["'][^>]+content\s*=\s*["'][^"']*url=([^"'\s]+)""",
    re.IGNORECASE,
)
_SRCSET_RE = re.compile(r"""srcset\s*=\s*["']([^"']+)["']""", re.IGNORECASE)


def extract_html(base_url: str, body: str) -> Iterator[Link]:
    for match in _HTML_ATTR_RE.finditer(body):
        yield from _abs(base_url, match.group(1), "html_href")
    for match in _META_REFRESH_RE.finditer(body):
        yield from _abs(base_url, match.group(1), "html_meta_refresh")
    for match in _SRCSET_RE.finditer(body):
        for candidate in match.group(1).split(","):
            url = candidate.strip().split(" ", 1)[0]
            yield from _abs(base_url, url, "html_srcset")


# --- JavaScript --------------------------------------------------------------------------

# Static and dynamic imports, plus fetch/axios string targets and quoted path-like strings.
_JS_IMPORT_RE = re.compile(
    r"""(?:import\s[^'"]*?from\s*|import\s*|export\s[^'"]*?from\s*|require\s*\(\s*|import\s*\(\s*)"""
    r"""['"]([^'"]{1,2048})['"]""",
)
_JS_FETCH_RE = re.compile(
    r"""(?:fetch|axios(?:\.\w+)?|\.(?:get|post|put|delete|patch|open))\s*\(\s*['"]([^'"]{1,2048})['"]""",
)


def extract_js(base_url: str, body: str) -> Iterator[Link]:
    for match in _JS_IMPORT_RE.finditer(body):
        yield from _abs(base_url, match.group(1), "js_import", require_scheme_or_path=True)
    for match in _JS_FETCH_RE.finditer(body):
        yield from _abs(base_url, match.group(1), "js_fetch", require_scheme_or_path=True)


# --- CSS ---------------------------------------------------------------------------------

_CSS_URL_RE = re.compile(r"""url\(\s*['"]?([^'")]{1,2048})['"]?\s*\)""", re.IGNORECASE)
_CSS_IMPORT_RE = re.compile(r"""@import\s+['"]([^'"]{1,2048})['"]""", re.IGNORECASE)


def extract_css(base_url: str, body: str) -> Iterator[Link]:
    for rx, reason in ((_CSS_URL_RE, "css_url"), (_CSS_IMPORT_RE, "css_import")):
        for match in rx.finditer(body):
            yield from _abs(base_url, match.group(1), reason)


# --- XML / RSS / Atom / sitemap ----------------------------------------------------------

_XML_LOC_RE = re.compile(r"<loc>\s*([^<\s]{1,2048})\s*</loc>", re.IGNORECASE)
_XML_HREF_RE = re.compile(r"""<(?:link|url|a)[^>]*href\s*=\s*["']([^"']{1,2048})["']""", re.I)
_RSS_LINK_RE = re.compile(r"<link>\s*([^<\s]{1,2048})\s*</link>", re.IGNORECASE)


def extract_xml(base_url: str, body: str) -> Iterator[Link]:
    for rx, reason in ((_XML_LOC_RE, "sitemap_loc"), (_RSS_LINK_RE, "rss_link"),
                       (_XML_HREF_RE, "xml_href")):
        for match in rx.finditer(body):
            yield from _abs(base_url, _unescape(match.group(1)), reason)


# --- JSON (incl. OpenAPI/Swagger, source maps, generic URL values) -----------------------

_URL_IN_TEXT_RE = re.compile(r"""https?://[^\s"'<>\\)]{1,2048}""")
_HTTP_METHODS = ("get", "put", "post", "delete", "patch", "head", "options", "trace")


def extract_json(base_url: str, body: str) -> tuple[list[Link], list[ApiEndpoint]]:
    """Extract child URLs and (if the document is an OpenAPI/Swagger spec) API endpoints
    from a JSON body. A source map's ``sources`` are followed too. Falls back to scraping
    http(s) URLs out of the raw text when the body is not valid JSON."""
    links: list[Link] = []
    endpoints: list[ApiEndpoint] = []
    try:
        data = json.loads(body)
    except (ValueError, TypeError):
        for match in _URL_IN_TEXT_RE.finditer(body):
            links.extend(_abs(base_url, match.group(0), "json_text_url"))
        return links, endpoints

    if isinstance(data, dict) and ("openapi" in data or "swagger" in data) and "paths" in data:
        endpoints.extend(_openapi_endpoints(base_url, data))
    # Source map: pull the original source file references.
    if isinstance(data, dict) and isinstance(data.get("sources"), list):
        src_root = str(data.get("sourceRoot") or "")
        for src in data["sources"]:
            links.extend(_abs(base_url, urljoin(src_root, str(src)), "sourcemap_source"))
    # Generic: any string value that looks like an http(s) URL.
    for value in _iter_strings(data):
        if value.startswith(("http://", "https://")):
            links.extend(_abs(base_url, value, "json_url_value"))
    return links, endpoints


def _openapi_endpoints(base_url: str, spec: dict[str, Any]) -> Iterator[ApiEndpoint]:
    version = str(spec.get("openapi") or spec.get("swagger") or "")
    api_type = "OpenAPI" if "openapi" in spec else "Swagger"
    servers = _openapi_servers(base_url, spec)
    global_auth = bool(spec.get("security"))
    paths = spec.get("paths")
    if not isinstance(paths, dict):
        return
    for path, item in paths.items():
        if not isinstance(item, dict):
            continue
        for method, operation in item.items():
            if method.lower() not in _HTTP_METHODS:
                continue
            params = _openapi_params(item, operation)
            auth = global_auth or (
                isinstance(operation, dict) and bool(operation.get("security"))
            )
            for server in servers:
                yield ApiEndpoint(
                    endpoint=_join_path(server, str(path)),
                    method=method.upper(),
                    api_type=api_type,
                    source_url=base_url,
                    parameters=tuple(params),
                    auth_indicator=auth,
                    spec_version=version or None,
                )


def _openapi_servers(base_url: str, spec: dict[str, Any]) -> list[str]:
    servers: list[str] = []
    for server in spec.get("servers") or []:
        if isinstance(server, dict) and server.get("url"):
            servers.append(urljoin(base_url, str(server["url"])))
    if not servers:  # Swagger 2.0 host + basePath, or default to the spec's own origin
        parts = urlsplit(base_url)
        host = str(spec.get("host") or parts.netloc)
        scheme = (spec.get("schemes") or [parts.scheme or "https"])[0]
        base_path = str(spec.get("basePath") or "")
        servers.append(f"{scheme}://{host}{base_path}" if host else base_url)
    return servers


def _openapi_params(item: dict[str, Any], operation: Any) -> list[str]:
    # Parameters shared across the path item, then the operation's own (OpenAPI merges both).
    op_params = operation.get("parameters") if isinstance(operation, dict) else None
    names: list[str] = []
    for source in (item.get("parameters"), op_params):
        for param in source or []:
            if isinstance(param, dict) and param.get("name"):
                names.append(str(param["name"]))
    return list(dict.fromkeys(names))


# --- GraphQL ptr detection ---------------------------------------------------------------

_GRAPHQL_PATH_RE = re.compile(r"/graphi?ql(?:/|$)|/api/graphql(?:/|$)", re.IGNORECASE)


def looks_like_graphql(url: str) -> bool:
    return bool(_GRAPHQL_PATH_RE.search(urlsplit(url).path))


# --- shared helpers ----------------------------------------------------------------------


def _abs(
    base_url: str, raw: str, reason: str, *, require_scheme_or_path: bool = False
) -> Iterator[Link]:
    raw = (raw or "").strip()
    if not raw or raw.startswith(("#", "data:", "javascript:", "mailto:", "tel:", "blob:")):
        return
    if require_scheme_or_path and not raw.startswith(("http://", "https://", "/", "./", "../")):
        return  # a bare module specifier ("react") is not a fetchable URL
    try:
        absolute = urljoin(base_url, raw)
    except ValueError:
        return
    parts = urlsplit(absolute)
    if parts.scheme in ("http", "https") and parts.netloc:
        yield Link(url=absolute, reason=reason)


def _iter_strings(data: object, _depth: int = 0) -> Iterator[str]:
    if _depth > 6:
        return
    if isinstance(data, str):
        yield data
    elif isinstance(data, dict):
        for value in data.values():
            yield from _iter_strings(value, _depth + 1)
    elif isinstance(data, list):
        for value in data[:500]:
            yield from _iter_strings(value, _depth + 1)


def _join_path(server: str, path: str) -> str:
    return server.rstrip("/") + "/" + path.lstrip("/") if path else server


def _unescape(value: str) -> str:
    return (
        value.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">")
        .replace("&quot;", '"').replace("&#39;", "'")
    )
