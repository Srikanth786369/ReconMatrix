"""Repository for the ``secret`` table — credential-shaped strings found during recon,
deduplicated on ``(secret_type, value_hash)`` so the same secret seen in two files is one
row. The raw value is never stored (only the masked rendering + hash)."""

from __future__ import annotations

from sqlalchemy.orm import Session

from reconmatrix.core.domain.secret import Secret
from reconmatrix.infrastructure.persistence.models import SecretRecord


class SecretRepository:
    def __init__(self, session: Session, scan_id: str) -> None:
        self._session = session
        self._scan_id = scan_id

    def upsert(self, secret: Secret) -> int:
        existing = (
            self._session.query(SecretRecord)
            .filter_by(
                scan_id=self._scan_id,
                secret_type=secret.secret_type,
                value_hash=secret.value_hash,
            )
            .one_or_none()
        )
        if existing is not None:
            # keep the strongest confidence and the first source seen
            existing.confidence = max(existing.confidence, secret.confidence)
            return existing.id
        record = SecretRecord(
            scan_id=self._scan_id,
            secret_type=secret.secret_type,
            masked_value=secret.masked_value,
            value_hash=secret.value_hash,
            confidence=secret.confidence,
            severity=secret.severity,
            source=secret.source,
            line_number=secret.line_number,
            snippet=secret.snippet,
            source_plugin=secret.source_plugin,
        )
        self._session.add(record)
        self._session.flush()
        return record.id

    def list_all(self) -> list[Secret]:
        records = self._session.query(SecretRecord).filter_by(scan_id=self._scan_id).all()
        return [
            Secret(
                secret_type=r.secret_type,
                masked_value=r.masked_value,
                value_hash=r.value_hash,
                confidence=r.confidence,
                severity=r.severity,
                source=r.source,
                line_number=r.line_number,
                snippet=r.snippet,
                source_plugin=r.source_plugin,
            )
            for r in records
        ]
