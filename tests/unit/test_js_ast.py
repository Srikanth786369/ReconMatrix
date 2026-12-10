"""AST JavaScript extraction (esprima) — structural endpoints from real call/import nodes,
with a clean regex-fallback signal when parsing fails."""

from __future__ import annotations

from reconmatrix.application.services.js_ast import extract_from_ast


def _cats(pairs: list[tuple[str, str]]) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for category, value in pairs:
        out.setdefault(category, set()).add(value)
    return out


def test_extracts_fetch_axios_websocket() -> None:
    body = """
    fetch("/api/v1/users");
    axios.post("/login", {a: 1});
    const ws = new WebSocket("wss://example.com/socket");
    """
    pairs = extract_from_ast(body)
    assert pairs is not None
    cats = _cats(pairs)
    assert "/api/v1/users" in cats.get("fetch_call", set())
    assert "/login" in cats.get("axios_call", set())
    assert "wss://example.com/socket" in cats.get("websocket", set())


def test_extracts_imports_and_dynamic_import() -> None:
    body = 'import x from "./module.js"; const c = () => import("./chunk.js");'
    pairs = extract_from_ast(body)
    assert pairs is not None
    imports = _cats(pairs).get("import", set())
    assert "./module.js" in imports
    assert "./chunk.js" in imports


def test_no_garbage_from_minified_access() -> None:
    # Minified member access / short tokens must not become endpoints.
    body = 'var x = a.b.c; var y = "/n"; var z = t.default; fetch("/api/orders");'
    pairs = extract_from_ast(body)
    assert pairs is not None
    values = {v for _, v in pairs}
    assert "/api/orders" in values
    assert "/n" not in values
    assert "t.default" not in values


def test_graphql_and_rest_routing() -> None:
    body = 'const q = "/graphql"; const r = "/api/v2/items";'
    pairs = extract_from_ast(body)
    assert pairs is not None
    cats = _cats(pairs)
    assert "/graphql" in cats.get("graphql", set())
    assert "/api/v2/items" in cats.get("rest_api", set())


def test_unparseable_returns_none() -> None:
    # A hard syntax error esprima can't tolerate -> None (caller falls back to regex).
    assert extract_from_ast("const let const == =>=>") is None


def test_export_names() -> None:
    body = "export const apiClient = 1; export function doThing() {}"
    pairs = extract_from_ast(body)
    assert pairs is not None
    exports = _cats(pairs).get("export", set())
    assert "apiClient" in exports
    assert "doThing" in exports
