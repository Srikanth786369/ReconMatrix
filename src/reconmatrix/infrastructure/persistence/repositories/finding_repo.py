"""Repository for the ``interesting_finding`` table — recon-artifact exposures (a
reachable ``.git/``, an admin panel, a devops tool, etc.), never a vulnerability verdict.
"""

from __future__ import annotations

from sqlalchemy.orm import Session

from reconmatrix.core.domain.finding import InterestingFinding
from reconmatrix.infrastructure.persistence.models import InterestingFindingRecord, URLRecord


class InterestingFindingRepository:
    def __init__(self, session: Session, scan_id: str) -> None:
        self._session = session
        self._scan_id = scan_id

    def add(self, finding: InterestingFinding) -> int:
        existing = (
            self._session.query(InterestingFindingRecord)
            .filter_by(
                scan_id=self._scan_id,
                finding_type=finding.finding_type.value,
                evidence=finding.evidence,
            )
            .one_or_none()
        )
        if existing is not None:
            return existing.id

        url_id = None
        if finding.url is not None:
            url_record = (
                self._session.query(URLRecord)
                .filter_by(scan_id=self._scan_id, normalized_url=finding.url)
                .one_or_none()
            )
            url_id = url_record.id if url_record else None

        record = InterestingFindingRecord(
            scan_id=self._scan_id,
            url_id=url_id,
            finding_type=finding.finding_type.value,
            evidence=finding.evidence,
            note=finding.note,
            source_plugin=finding.source_plugin,
            url=finding.url,
            severity=finding.severity.value if finding.severity else None,
            confidence=finding.confidence,
            status_code=finding.status_code,
        )
        self._session.add(record)
        self._session.flush()
        return record.id

    def list_all(self) -> list[InterestingFinding]:
        records = (
            self._session.query(InterestingFindingRecord).filter_by(scan_id=self._scan_id).all()
        )
        return [
            InterestingFinding(
                finding_type=r.finding_type,
                url=(r.url_id and self._url_for(r.url_id)) or r.url,
                evidence=r.evidence,
                note=r.note,
                source_plugin=r.source_plugin,
                severity=r.severity,
                confidence=r.confidence,
                status_code=r.status_code,
            )
            for r in records
        ]

    def _url_for(self, url_id: int) -> str | None:
        record = self._session.get(URLRecord, url_id)
        return record.normalized_url if record else None
