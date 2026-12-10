"""Repository for the ``screenshot`` table. Only the file path is stored/referenced —
image bytes never enter the database or the HTML report.
"""

from __future__ import annotations

from sqlalchemy.orm import Session

from reconmatrix.core.domain.screenshot import Screenshot
from reconmatrix.infrastructure.persistence.models import HostRecord, ScreenshotRecord


class ScreenshotRepository:
    def __init__(self, session: Session, scan_id: str) -> None:
        self._session = session
        self._scan_id = scan_id

    def upsert(self, screenshot: Screenshot, host_id: int) -> int:
        existing = (
            self._session.query(ScreenshotRecord)
            .filter_by(scan_id=self._scan_id, host_id=host_id)
            .one_or_none()
        )
        if existing is None:
            record = ScreenshotRecord(
                scan_id=self._scan_id,
                host_id=host_id,
                file_path=screenshot.file_path,
                status=screenshot.status,
                ocr_text=screenshot.ocr_text,
                ocr_json=screenshot.ocr or {},
            )
            self._session.add(record)
            self._session.flush()
            return record.id
        existing.file_path = screenshot.file_path
        existing.status = screenshot.status
        # OCR is a later, additive pass: only overwrite when the incoming screenshot carries
        # OCR data, so a plain re-capture never wipes an earlier OCR result.
        if screenshot.ocr_text is not None:
            existing.ocr_text = screenshot.ocr_text
        if screenshot.ocr:
            existing.ocr_json = screenshot.ocr
        self._session.flush()
        return existing.id

    def list_all(self) -> list[Screenshot]:
        rows = (
            self._session.query(ScreenshotRecord, HostRecord.url)
            .join(HostRecord, ScreenshotRecord.host_id == HostRecord.id)
            .filter(ScreenshotRecord.scan_id == self._scan_id)
            .all()
        )
        return [
            Screenshot(
                host_url=url,
                file_path=record.file_path,
                status=record.status,
                ocr_text=record.ocr_text,
                ocr=record.ocr_json or {},
            )
            for record, url in rows
        ]
