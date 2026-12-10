"""Repository for the ``technology`` table (CMS/framework/language/library detections)."""

from __future__ import annotations

from sqlalchemy.orm import Session

from reconmatrix.core.domain.technology import Technology
from reconmatrix.infrastructure.persistence.models import HostRecord, TechnologyRecord


class TechnologyRepository:
    def __init__(self, session: Session, scan_id: str) -> None:
        self._session = session
        self._scan_id = scan_id

    def upsert(self, technology: Technology, host_id: int) -> int:
        existing = (
            self._session.query(TechnologyRecord)
            .filter_by(
                host_id=host_id, name=technology.name, source_plugin=technology.source_plugin
            )
            .one_or_none()
        )
        if existing is None:
            record = TechnologyRecord(
                scan_id=self._scan_id,
                host_id=host_id,
                name=technology.name,
                category=technology.category,
                version=technology.version,
                source_plugin=technology.source_plugin,
            )
            self._session.add(record)
            self._session.flush()
            return record.id
        existing.category = technology.category or existing.category
        existing.version = technology.version or existing.version
        self._session.flush()
        return existing.id

    def list_all(self) -> list[Technology]:
        rows = (
            self._session.query(TechnologyRecord, HostRecord.url)
            .join(HostRecord, TechnologyRecord.host_id == HostRecord.id)
            .filter(TechnologyRecord.scan_id == self._scan_id)
            .all()
        )
        return [
            Technology(
                host_url=url,
                name=record.name,
                category=record.category,
                version=record.version,
                source_plugin=record.source_plugin,
            )
            for record, url in rows
        ]
