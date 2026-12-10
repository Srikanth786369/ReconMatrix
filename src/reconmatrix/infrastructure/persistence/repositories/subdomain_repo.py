"""Repository for the ``subdomain`` table.

Upsert on ``(scan_id, name)`` is what turns "assetfinder and subfinder both found
www.example.com" into one row with merged ``source_plugins`` provenance instead of two
duplicate rows — the dedup invariant lives here, not in caller discipline.
"""

from __future__ import annotations

from collections.abc import Iterable

from sqlalchemy.orm import Session

from reconmatrix.core.domain.subdomain import Subdomain
from reconmatrix.infrastructure.persistence.models import SubdomainRecord


class SubdomainRepository:
    def __init__(self, session: Session, scan_id: str) -> None:
        self._session = session
        self._scan_id = scan_id

    def upsert(self, subdomain: Subdomain) -> int:
        existing = (
            self._session.query(SubdomainRecord)
            .filter_by(scan_id=self._scan_id, name=subdomain.name)
            .one_or_none()
        )
        if existing is None:
            record = SubdomainRecord(
                scan_id=self._scan_id,
                name=subdomain.name,
                source_plugins_json=sorted(subdomain.source_plugins),
                first_seen=subdomain.first_seen,
                tags_json=sorted(subdomain.tags),
            )
            self._session.add(record)
            self._session.flush()
            return record.id
        existing.source_plugins_json = sorted(
            set(existing.source_plugins_json) | subdomain.source_plugins
        )
        existing.tags_json = sorted(set(existing.tags_json) | subdomain.tags)
        self._session.flush()
        return existing.id

    def upsert_many(self, subdomains: Iterable[Subdomain]) -> int:
        count = 0
        for subdomain in subdomains:
            self.upsert(subdomain)
            count += 1
        return count

    def get_id_by_name(self, name: str) -> int | None:
        record = (
            self._session.query(SubdomainRecord)
            .filter_by(scan_id=self._scan_id, name=name.strip().lower().rstrip("."))
            .one_or_none()
        )
        return record.id if record else None

    def list_all(self) -> list[Subdomain]:
        records = self._session.query(SubdomainRecord).filter_by(scan_id=self._scan_id).all()
        return [
            Subdomain(
                name=r.name,
                source_plugins=set(r.source_plugins_json),
                first_seen=r.first_seen,
                tags=set(r.tags_json),
            )
            for r in records
        ]
