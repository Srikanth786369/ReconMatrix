"""AST-based JavaScript endpoint extraction (docs/ARCHITECTURE.md section 4).

Parses a JS body into a real syntax tree with ``esprima`` and reads endpoints from the
*actual* call/import nodes — ``fetch(...)``, ``axios.get(...)``, ``new WebSocket(...)``,
dynamic ``import(...)``, ``XMLHttpRequest.open(...)``, ``import``/``export`` — instead of
regex-matching a minified blob. Because it extracts complete string-literal arguments from
structured nodes, it never yields webpack runtime fragments, broken regex captures, or
half-tokens: the classes of false positive the regex extractor has to defend against.

It deliberately does NOT cover credential-shaped strings (Stripe/JWT/AWS/…): those are
values that can appear anywhere and are the regex secret pass's job. :func:`extract_from_ast`
returns ``None`` when esprima cannot parse the body (modern syntax it doesn't support, or a
body too large), which is the signal for the caller to fall back to the regex extractor —
so behaviour is never worse than before, only better when parsing succeeds.
"""

from __future__ import annotations

from typing import Any

import esprima

from reconmatrix.application.services.ingest_filter import is_meaningful_endpoint

# Categories the AST pass produces (the caller suppresses the regex versions of exactly
# these when AST parsing succeeds, keeping regex for secrets/source-maps/references).
AST_COVERED_CATEGORIES = frozenset(
    {"fetch_call", "axios_call", "websocket", "graphql", "rest_api", "import", "export",
     "internal_endpoint"}
)

_MAX_AST_BYTES = 1_500_000  # skip AST for very large bodies (parse cost); regex handles them
_MAX_VALUE_LEN = 300
_MAX_INTERNAL_ENDPOINTS = 60
_MAX_EXPORTS = 60
_PARSE_OPTIONS = {"tolerant": True, "jsx": False}

_HTTP_METHODS = frozenset({"get", "post", "put", "delete", "patch", "head", "options"})
_STATIC_SUFFIXES = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".css", ".woff", ".woff2", ".ttf")


def _parse(body: str) -> dict[str, Any] | None:
    """Parse as a module first (handles import/export), then as a script. Returns the tree
    as plain nested dicts, or None if esprima can't parse it (the regex-fallback signal)."""
    for parser in (esprima.parseModule, esprima.parseScript):
        try:
            return dict(parser(body, _PARSE_OPTIONS).toDict())
        except Exception:  # noqa: BLE001 — parse-tolerance boundary; None => documented regex fallback
            continue
    return None


def _walk(node: Any) -> Any:
    """Yield every AST node (dicts carrying a ``type``) in the tree, depth-first."""
    if isinstance(node, dict):
        if "type" in node:
            yield node
        for value in node.values():
            yield from _walk(value)
    elif isinstance(node, list):
        for item in node:
            yield from _walk(item)


def _string_literal(node: Any) -> str | None:
    """The string value of a Literal or single-part TemplateLiteral node, else None."""
    if not isinstance(node, dict):
        return None
    value = node.get("value")
    if node.get("type") == "Literal" and isinstance(value, str):
        return value
    if node.get("type") == "TemplateLiteral":
        quasis = node.get("quasis") or []
        if len(quasis) == 1:
            cooked = (quasis[0].get("value") or {}).get("cooked")
            if isinstance(cooked, str):
                return cooked
    return None


def _arg(args: list[Any], index: int) -> str | None:
    return _string_literal(args[index]) if len(args) > index else None


def _categorize_route(value: str) -> str:
    lowered = value.lower()
    if "/graphql" in lowered:
        return "graphql"
    parts = value.split("/")
    if any(seg.startswith("v") and seg[1:].isdigit() for seg in parts):
        return "rest_api"
    return "internal_endpoint"


def _acceptable_route(value: str) -> bool:
    return (
        value.startswith("/")
        and not value.startswith("//")
        and len(value) > 1
        and not value.lower().endswith(_STATIC_SUFFIXES)
        and is_meaningful_endpoint(value)
    )


class _Collector:
    def __init__(self) -> None:
        self.pairs: list[tuple[str, str]] = []
        self._seen: set[tuple[str, str]] = set()
        self._internal = 0
        self._exports = 0

    def add(self, category: str, value: str) -> None:
        value = value.strip()
        if not value or len(value) > _MAX_VALUE_LEN:
            return
        if category == "internal_endpoint":
            if self._internal >= _MAX_INTERNAL_ENDPOINTS:
                return
            self._internal += 1
        if category == "export":
            if self._exports >= _MAX_EXPORTS:
                return
            self._exports += 1
        key = (category, value)
        if key in self._seen:
            return
        self._seen.add(key)
        self.pairs.append(key)


def _visit_call(node: dict[str, Any], out: _Collector) -> None:
    callee = node.get("callee") or {}
    args = node.get("arguments") or []
    ctype = callee.get("type")

    if ctype == "Import":  # dynamic import("./chunk")
        value = _arg(args, 0)
        if value:
            out.add("import", value)
        return
    if ctype == "Identifier":
        name = callee.get("name")
        value = _arg(args, 0)
        if name == "fetch" and value:
            out.add("fetch_call", value)
        elif name == "axios" and value:
            out.add("axios_call", value)
        elif name in {"io", "connect"} and value:  # socket.io / websocket client
            out.add("websocket", value)
        return
    if ctype == "MemberExpression":
        obj = callee.get("object") or {}
        prop = callee.get("property") or {}
        prop_name = prop.get("name")
        if obj.get("name") == "axios" and prop_name in _HTTP_METHODS:
            value = _arg(args, 0)
            if value:
                out.add("axios_call", value)
        elif prop_name == "open":  # xhr.open(method, url) -> treat as an API call
            value = _arg(args, 1)
            if value and _acceptable_route(value):
                out.add("fetch_call", value)


def _visit(node: dict[str, Any], out: _Collector) -> None:
    ntype = node.get("type")
    if ntype == "CallExpression":
        _visit_call(node, out)
    elif ntype == "NewExpression":
        callee = node.get("callee") or {}
        if callee.get("name") in {"WebSocket", "ReconnectingWebSocket"}:
            value = _arg(node.get("arguments") or [], 0)
            if value:
                out.add("websocket", value)
    elif ntype in {"ImportDeclaration", "ExportAllDeclaration", "ExportNamedDeclaration"}:
        source = _string_literal(node.get("source"))
        if source:
            out.add("import", source)
        _visit_export_names(node, out)
    elif ntype == "Literal":
        value = node.get("value")
        if isinstance(value, str) and _acceptable_route(value):
            out.add(_categorize_route(value), value)


def _visit_export_names(node: dict[str, Any], out: _Collector) -> None:
    if node.get("type") != "ExportNamedDeclaration":
        return
    declaration = node.get("declaration") or {}
    dtype = declaration.get("type")
    if dtype in {"FunctionDeclaration", "ClassDeclaration"}:
        name = (declaration.get("id") or {}).get("name")
        if name:
            out.add("export", name)
    elif dtype == "VariableDeclaration":
        for decl in declaration.get("declarations") or []:
            name = (decl.get("id") or {}).get("name")
            if name:
                out.add("export", name)


def extract_from_ast(body: str) -> list[tuple[str, str]] | None:
    """Return ``(category, value)`` endpoint pairs extracted from the JS AST, or ``None``
    if the body can't be AST-parsed (caller falls back to the regex extractor)."""
    if len(body) > _MAX_AST_BYTES:
        return None
    tree = _parse(body)
    if tree is None:
        return None
    collector = _Collector()
    try:
        for node in _walk(tree):
            _visit(node, collector)
    except RecursionError:
        return None
    return collector.pairs
