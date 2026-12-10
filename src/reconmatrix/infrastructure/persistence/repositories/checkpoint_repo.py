"""Repository for the ``checkpoint`` table — enables ``reconmatrix scan --resume``."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy.orm import Session

from reconmatrix.core.enums import PipelineStage, PluginStatus
from reconmatrix.infrastructure.persistence.models import CheckpointRecord


class CheckpointRepository:
    def __init__(self, session: Session, scan_id: str) -> None:
        self._session = session
        self._scan_id = scan_id

    def mark(self, stage: PipelineStage, plugin_name: str, status: PluginStatus) -> None:
        existing = (
            self._session.query(CheckpointRecord)
            .filter_by(scan_id=self._scan_id, stage=stage.value, plugin_name=plugin_name)
            .one_or_none()
        )
        now = datetime.now(UTC)
        if existing is None:
            self._session.add(
                CheckpointRecord(
                    scan_id=self._scan_id,
                    stage=stage.value,
                    plugin_name=plugin_name,
                    status=status.value,
                    updated_at=now,
                )
            )
        else:
            existing.status = status.value
            existing.updated_at = now

    def is_done(self, stage: PipelineStage, plugin_name: str) -> bool:
        existing = (
            self._session.query(CheckpointRecord)
            .filter_by(scan_id=self._scan_id, stage=stage.value, plugin_name=plugin_name)
            .one_or_none()
        )
        return existing is not None and existing.status == PluginStatus.SUCCESS.value
