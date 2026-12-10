"""Endpoint/secret extracted from a collected JavaScript file's body (the LinkFinder /
JSParser equivalent — see stage 9 of docs/ARCHITECTURE.md).
"""

from __future__ import annotations

from pydantic import BaseModel


class JavascriptEndpoint(BaseModel):
    """One endpoint, route, or credential-shaped string found inside a JS file."""

    source_url: str
    endpoint: str
    category: str
