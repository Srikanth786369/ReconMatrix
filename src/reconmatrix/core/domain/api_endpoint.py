"""Normalized API endpoint — one route observed or discovered during recon.

Populated from OpenAPI/Swagger documents, GraphQL/WebSocket references, and API-shaped
URLs/JS calls found by the crawler. Carries the evidence needed downstream (method,
parameters, auth indicator, spec version), its provenance and validation state, and whether
it is in authorized scope. ``validation`` distinguishes a *candidate* (a string/filename
match) from a *confirmed* observation (a successful probe) — a documented path alone never
counts as live.
"""

from __future__ import annotations

from pydantic import BaseModel, Field


class ApiEndpoint(BaseModel):
    endpoint: str  # normalized absolute URL (or path when no origin is derivable)
    host: str = ""
    method: str = "GET"
    api_type: str = "REST"  # REST | OpenAPI | Swagger | GraphQL | WebSocket | gRPC-Web
    parameters: list[str] = Field(default_factory=list)
    auth_indicator: bool = False
    spec_version: str | None = None
    content_type: str | None = None
    source: str = ""  # discovery source: "crawler:openapi", "js:fetch_call", …
    source_url: str | None = None  # the document/file the endpoint was found in
    status_code: int | None = None
    validation: str = "candidate"  # candidate | confirmed
    in_scope: bool = True
    confidence: int = 50
