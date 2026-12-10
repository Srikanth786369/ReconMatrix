"""Source-map parsing (docs/ARCHITECTURE.md section 7).

A JavaScript source map (``*.map``) is JSON that carries the *original*, pre-minification
source of a bundle in its ``sourcesContent`` array. When one is left reachable in
production it hands an analyst the un-minified code — a rich place to recover endpoints,
comments, and hard-coded secrets that survived the build. This module is the pure parser;
the plugin does the fetching and feeds the recovered sources to the existing secret and
endpoint extractors. Recon only: it reads what the server already serves, nothing more.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from urllib.parse import urljoin

_SOURCE_MAPPING_URL_MARKER = "sourceMappingURL="


@dataclass(slots=True)
class SourceMap:
    """The useful parts of a parsed source map."""

    sources: list[str] = field(default_factory=list)  # original source file paths
    contents: list[str] = field(default_factory=list)  # recovered original source bodies


def parse_source_map(text: str) -> SourceMap | None:
    """Parse ``text`` as a source map. Returns None if it isn't valid JSON or doesn't look
    like a source map (so a random JSON response is never mistaken for one)."""
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    # A source map always carries "mappings"; require "sources"/"sourcesContent" too so a
    # plain JSON API response can't masquerade as one.
    if "mappings" not in data or ("sources" not in data and "sourcesContent" not in data):
        return None
    sources = [str(s) for s in (data.get("sources") or []) if s]
    contents = [c for c in (data.get("sourcesContent") or []) if isinstance(c, str) and c.strip()]
    if not sources and not contents:
        return None
    return SourceMap(sources=sources, contents=contents)


def sourcemap_url(js_url: str, body: str) -> str | None:
    """Resolve the ``//# sourceMappingURL=...`` reference in a JS body to an absolute URL,
    or None if there is none / it is an inline ``data:`` map (nothing to fetch)."""
    marker = body.rfind(_SOURCE_MAPPING_URL_MARKER)
    if marker == -1:
        return None
    ref = body[marker + len(_SOURCE_MAPPING_URL_MARKER):].strip()
    ref = ref.split()[0].strip("'\"*") if ref else ""
    if not ref or ref.startswith("data:"):
        return None
    return urljoin(js_url, ref)
