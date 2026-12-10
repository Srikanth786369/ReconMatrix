"""Repository for the ``waf`` table (wafw00f fingerprint results)."""

from __future__ import annotations

from sqlalchemy.orm import Session

from reconmatrix.core.domain.waf import WAFResult
from reconmatrix.infrastructure.persistence.models import HostRecord, WAFRecord


class WAFRepository:
    def __init__(self, session: Session, scan_id: str) -> None:
        self._session = session
        self._scan_id = scan_id

    def upsert(self, waf: WAFResult, host_id: int) -> int:
        existing = (
            self._session.query(WAFRecord)
            .filter_by(scan_id=self._scan_id, host_id=host_id)
            .one_or_none()
        )
        if existing is None:
            record = WAFRecord(
                scan_id=self._scan_id, host_id=host_id, name=waf.name, detected=waf.detected
            )
            self._session.add(record)
            self._session.flush()
            return record.id
        existing.name = waf.name or existing.name
        existing.detected = existing.detected or waf.detected
        self._session.flush()
        return existing.id

    def list_all(self) -> list[WAFResult]:
        rows = (
            self._session.query(WAFRecord, HostRecord.url)
            .join(HostRecord, WAFRecord.host_id == HostRecord.id)
            .filter(WAFRecord.scan_id == self._scan_id)
            .all()
        )
        return [
            WAFResult(
                host_url=url,
                name=record.name,
                detected=record.detected,
                source_plugin="wafw00f",
            )
            for record, url in rows
        ]
