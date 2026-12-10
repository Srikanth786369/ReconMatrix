"""Repository for the ``whois_record`` table."""

from __future__ import annotations

from sqlalchemy.orm import Session

from reconmatrix.core.domain.whois import WhoisRecord
from reconmatrix.infrastructure.persistence.models import WhoisRecordRecord


class WhoisRepository:
    def __init__(self, session: Session, scan_id: str) -> None:
        self._session = session
        self._scan_id = scan_id

    def upsert(self, record: WhoisRecord) -> int:
        existing = (
            self._session.query(WhoisRecordRecord)
            .filter_by(scan_id=self._scan_id, domain=record.domain)
            .one_or_none()
        )
        if existing is None:
            row = WhoisRecordRecord(
                scan_id=self._scan_id,
                domain=record.domain,
                registrar=record.registrar,
                created_date=record.created_date,
                expiry_date=record.expiry_date,
                name_servers_json=record.name_servers,
                raw_json=record.raw,
            )
            self._session.add(row)
            self._session.flush()
            return row.id
        existing.registrar = record.registrar or existing.registrar
        existing.created_date = record.created_date or existing.created_date
        existing.expiry_date = record.expiry_date or existing.expiry_date
        existing.name_servers_json = record.name_servers or existing.name_servers_json
        existing.raw_json = record.raw or existing.raw_json
        self._session.flush()
        return existing.id

    def list_all(self) -> list[WhoisRecord]:
        records = self._session.query(WhoisRecordRecord).filter_by(scan_id=self._scan_id).all()
        return [
            WhoisRecord(
                domain=r.domain,
                registrar=r.registrar,
                created_date=r.created_date,
                expiry_date=r.expiry_date,
                name_servers=r.name_servers_json,
                raw=r.raw_json,
            )
            for r in records
        ]
