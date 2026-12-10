"""Repository for the ``directory`` table (feroxbuster brute-force results)."""

from __future__ import annotations

from sqlalchemy.orm import Session

from reconmatrix.infrastructure.persistence.models import DirectoryRecord


class DirectoryEntry:
    __slots__ = ("url", "status_code", "content_length", "source_plugin")

    def __init__(
        self,
        url: str,
        status_code: int | None,
        content_length: int | None,
        source_plugin: str,
    ) -> None:
        self.url = url
        self.status_code = status_code
        self.content_length = content_length
        self.source_plugin = source_plugin


class DirectoryRepository:
    def __init__(self, session: Session, scan_id: str) -> None:
        self._session = session
        self._scan_id = scan_id

    def upsert(self, entry: DirectoryEntry) -> int:
        existing = (
            self._session.query(DirectoryRecord)
            .filter_by(scan_id=self._scan_id, url=entry.url)
            .one_or_none()
        )
        if existing is None:
            record = DirectoryRecord(
                scan_id=self._scan_id,
                url=entry.url,
                status_code=entry.status_code,
                content_length=entry.content_length,
                source_plugin=entry.source_plugin,
            )
            self._session.add(record)
            self._session.flush()
            return record.id
        existing.status_code = entry.status_code or existing.status_code
        existing.content_length = entry.content_length or existing.content_length
        self._session.flush()
        return existing.id

    def list_all(self) -> list[DirectoryEntry]:
        records = self._session.query(DirectoryRecord).filter_by(scan_id=self._scan_id).all()
        return [
            DirectoryEntry(
                url=r.url,
                status_code=r.status_code,
                content_length=r.content_length,
                source_plugin=r.source_plugin,
            )
            for r in records
        ]
