"""URL domain model — the unit collected by gau/waymore/waybackurls/katana and classified
by the URL classification stage.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from urllib.parse import urlsplit

from pydantic import BaseModel, Field, computed_field, field_validator

from reconmatrix.core.enums import URLCategory


def _utcnow() -> datetime:
    return datetime.now(UTC)


class URL(BaseModel):
    """A collected URL. ``normalized_url`` is the canonical dedup key (see
    ``application/services/normalizer.py``); ``raw_url`` preserves what the tool emitted.

    ``first_seen``/``last_seen`` bracket when the URL was observed (``last_seen`` is
    refreshed each time another tool re-reports it), and ``url_hash`` is a stable identity
    hash of the normalized URL — a compact key for cross-referencing and change tracking.
    """

    raw_url: str
    normalized_url: str
    scheme: str
    host: str
    path: str
    query_keys: set[str] = Field(default_factory=set)
    status_code: int | None = None
    content_type: str | None = None
    content_length: int | None = None
    # Active-probe metadata (populated by the httpx URL-probe plugin; None until probed).
    title: str | None = None
    server: str | None = None
    redirect_location: str | None = None
    response_time_ms: float | None = None
    favicon_hash: str | None = None
    content_hash: str | None = None
    technologies: list[str] = Field(default_factory=list)
    is_alive: bool | None = None
    categories: set[URLCategory] = Field(default_factory=set)
    source_plugins: set[str] = Field(default_factory=set)
    first_seen: datetime = Field(default_factory=_utcnow)
    last_seen: datetime = Field(default_factory=_utcnow)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def url_hash(self) -> str:
        """Stable SHA-1 of the normalized URL (identity/dedup key, serialized into the
        report). Kept in the domain layer with stdlib hashlib so the model stays free of
        application-layer imports."""
        return hashlib.sha1(
            self.normalized_url.encode("utf-8", errors="replace"), usedforsecurity=False
        ).hexdigest()

    @field_validator("scheme")
    @classmethod
    def _validate_scheme(cls, value: str) -> str:
        if value not in ("http", "https"):
            raise ValueError(f"unsupported URL scheme: {value!r}")
        return value

    @classmethod
    def from_raw(cls, raw_url: str, normalized_url: str, source_plugin: str) -> URL:
        parts = urlsplit(normalized_url)
        query_keys = {kv.split("=", 1)[0] for kv in parts.query.split("&") if kv}
        return cls(
            raw_url=raw_url,
            normalized_url=normalized_url,
            scheme=parts.scheme,
            host=parts.hostname or "",
            path=parts.path or "/",
            query_keys=query_keys,
            source_plugins={source_plugin},
        )
