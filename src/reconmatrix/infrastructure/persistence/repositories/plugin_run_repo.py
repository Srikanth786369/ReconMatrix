"""Repository for the ``plugin_run`` audit/performance table."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy.orm import Session

from reconmatrix.application.plugins.result import PluginRunSummary
from reconmatrix.infrastructure.persistence.models import PluginRunRecord


class PluginRunRepository:
    def __init__(self, session: Session, scan_id: str) -> None:
        self._session = session
        self._scan_id = scan_id

    def record(
        self, summary: PluginRunSummary, started_at: datetime, finished_at: datetime
    ) -> None:
        self._session.add(
            PluginRunRecord(
                scan_id=self._scan_id,
                plugin_name=summary.plugin_name,
                stage=summary.stage,
                status=summary.status,
                started_at=started_at,
                finished_at=finished_at,
                exit_code=summary.exit_code,
                retries=summary.retries,
                error_message=summary.error_message,
                output_lines=summary.items_collected,
            )
        )

    def list_all(self) -> list[dict[str, object]]:
        """Plain dicts, not ORM rows — callers (e.g. the report generator) shouldn't
        need to know about the persistence layer's SQLAlchemy models."""
        records = self._session.query(PluginRunRecord).filter_by(scan_id=self._scan_id).all()
        return [
            {
                "plugin_name": r.plugin_name,
                "stage": r.stage,
                "status": r.status,
                "started_at": r.started_at.isoformat() if r.started_at else None,
                "finished_at": r.finished_at.isoformat() if r.finished_at else None,
                "duration_seconds": (
                    (r.finished_at - r.started_at).total_seconds()
                    if r.started_at and r.finished_at
                    else None
                ),
                "exit_code": r.exit_code,
                "retries": r.retries,
                "error_message": r.error_message,
                "output_lines": r.output_lines,
            }
            for r in records
        ]
