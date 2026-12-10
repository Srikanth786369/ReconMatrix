"""Repository for the ``scan`` table — one row per scan run."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from reconmatrix.core.domain.target import Scope, Target
from reconmatrix.core.enums import ScanStatus
from reconmatrix.infrastructure.persistence.models import ScanRecord


class ScanRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def create(
        self, scan_id: str, target: Target, config_snapshot: dict[str, Any] | None = None
    ) -> None:
        record = ScanRecord(
            id=scan_id,
            target=target.raw_input,
            scope_json=target.scope.model_dump(mode="json"),
            started_at=datetime.now(UTC),
            status=ScanStatus.RUNNING.value,
            config_snapshot_json=config_snapshot or {},
        )
        self._session.add(record)
        self._session.flush()

    def mark_status(self, scan_id: str, status: ScanStatus) -> None:
        record = self._session.get(ScanRecord, scan_id)
        if record is None:
            return
        record.status = status.value
        if status in (ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED):
            record.finished_at = datetime.now(UTC)

    def exists(self, scan_id: str) -> bool:
        return self._session.get(ScanRecord, scan_id) is not None

    def get_summary(self, scan_id: str) -> dict[str, str | None] | None:
        record = self._session.get(ScanRecord, scan_id)
        if record is None:
            return None
        return {
            "id": record.id,
            "target": record.target,
            "status": record.status,
            "started_at": record.started_at.isoformat() if record.started_at else None,
            "finished_at": record.finished_at.isoformat() if record.finished_at else None,
        }

    def get_scope(self, scan_id: str) -> Scope | None:
        """The authorized scope the scan was started with (as persisted), or ``None``."""
        record = self._session.get(ScanRecord, scan_id)
        if record is None or not record.scope_json:
            return None
        return Scope.model_validate(record.scope_json)
