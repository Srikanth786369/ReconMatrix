"""Repository for the ``dns_record`` table."""

from __future__ import annotations

from sqlalchemy.orm import Session

from reconmatrix.core.domain.dns_record import DNSRecord
from reconmatrix.core.enums import DNSRecordType
from reconmatrix.infrastructure.persistence.models import DNSRecordRecord, SubdomainRecord


class DNSRecordRepository:
    def __init__(self, session: Session, scan_id: str) -> None:
        self._session = session
        self._scan_id = scan_id

    def upsert(self, record: DNSRecord, subdomain_id: int) -> None:
        existing = (
            self._session.query(DNSRecordRecord)
            .filter_by(
                subdomain_id=subdomain_id,
                record_type=record.record_type.value,
                value=record.value,
            )
            .one_or_none()
        )
        if existing is None:
            self._session.add(
                DNSRecordRecord(
                    subdomain_id=subdomain_id,
                    record_type=record.record_type.value,
                    value=record.value,
                    ttl=record.ttl,
                )
            )
        elif record.ttl is not None:
            existing.ttl = record.ttl

    def list_for_subdomain(self, subdomain_id: int) -> list[DNSRecord]:
        subdomain = self._session.get(SubdomainRecord, subdomain_id)
        name = subdomain.name if subdomain else ""
        records = (
            self._session.query(DNSRecordRecord).filter_by(subdomain_id=subdomain_id).all()
        )
        return [
            DNSRecord(
                subdomain_name=name,
                record_type=DNSRecordType(r.record_type),
                value=r.value,
                ttl=r.ttl,
            )
            for r in records
        ]
