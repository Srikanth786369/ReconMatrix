"""Repository for the ``osint_entry`` table — employee/org OSINT signals, deduplicated on
``(kind, value)``."""

from __future__ import annotations

from sqlalchemy.orm import Session

from reconmatrix.core.domain.osint import OsintEntry
from reconmatrix.infrastructure.persistence.models import OsintEntryRecord


class OsintRepository:
    def __init__(self, session: Session, scan_id: str) -> None:
        self._session = session
        self._scan_id = scan_id

    def upsert(self, entry: OsintEntry) -> int:
        existing = (
            self._session.query(OsintEntryRecord)
            .filter_by(scan_id=self._scan_id, kind=entry.kind, value=entry.value)
            .one_or_none()
        )
        if existing is not None:
            return existing.id
        record = OsintEntryRecord(
            scan_id=self._scan_id,
            kind=entry.kind,
            value=entry.value,
            handle=entry.handle,
            source=entry.source,
            source_plugin=entry.source_plugin,
        )
        self._session.add(record)
        self._session.flush()
        return record.id

    def list_all(self) -> list[OsintEntry]:
        records = self._session.query(OsintEntryRecord).filter_by(scan_id=self._scan_id).all()
        return [
            OsintEntry(
                kind=r.kind,
                value=r.value,
                handle=r.handle,
                source=r.source,
                source_plugin=r.source_plugin,
            )
            for r in records
        ]
