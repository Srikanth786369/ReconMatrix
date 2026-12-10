"""Repository for the ``cms`` table (CMS/framework fingerprint detections)."""

from __future__ import annotations

from sqlalchemy.orm import Session

from reconmatrix.core.domain.cms import CMSDetection
from reconmatrix.infrastructure.persistence.models import CMSRecord, HostRecord


class CMSRepository:
    def __init__(self, session: Session, scan_id: str) -> None:
        self._session = session
        self._scan_id = scan_id

    def upsert(self, detection: CMSDetection, host_id: int) -> int:
        existing = (
            self._session.query(CMSRecord)
            .filter_by(scan_id=self._scan_id, host_id=host_id, cms_name=detection.cms_name)
            .one_or_none()
        )
        if existing is None:
            record = CMSRecord(
                scan_id=self._scan_id,
                host_id=host_id,
                cms_name=detection.cms_name,
                confidence=detection.confidence,
                detection_methods_json=sorted(detection.detection_methods),
                version=detection.version,
                details_json=detection.details,
            )
            self._session.add(record)
            self._session.flush()
            return record.id
        # Keep the strongest confidence and merge how it was detected; fill version/details.
        existing.confidence = max(existing.confidence, detection.confidence)
        existing.detection_methods_json = sorted(
            set(existing.detection_methods_json) | set(detection.detection_methods)
        )
        existing.version = detection.version or existing.version
        if detection.details:
            existing.details_json = {**existing.details_json, **detection.details}
        self._session.flush()
        return existing.id

    def list_all(self) -> list[CMSDetection]:
        rows = (
            self._session.query(CMSRecord, HostRecord.url)
            .join(HostRecord, CMSRecord.host_id == HostRecord.id)
            .filter(CMSRecord.scan_id == self._scan_id)
            .all()
        )
        return [
            CMSDetection(
                host_url=url,
                cms_name=record.cms_name,
                confidence=record.confidence,
                detection_methods=list(record.detection_methods_json),
                version=record.version,
                details=dict(record.details_json),
            )
            for record, url in rows
        ]
