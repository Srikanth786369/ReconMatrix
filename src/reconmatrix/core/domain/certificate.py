"""TLS certificate domain model."""

from __future__ import annotations

from datetime import UTC, datetime

from pydantic import BaseModel, Field


class Certificate(BaseModel):
    """TLS certificate details observed for a host. ``not_before``/``not_after`` are
    expected to be timezone-aware (UTC); naive datetimes are treated as UTC.
    """

    host_url: str
    subject: str
    issuer: str
    san: list[str] = Field(default_factory=list)
    not_before: datetime | None = None
    not_after: datetime | None = None

    @property
    def is_expired(self) -> bool:
        if self.not_after is None:
            return False
        not_after = self.not_after.replace(tzinfo=self.not_after.tzinfo or UTC)
        return not_after < datetime.now(UTC)
