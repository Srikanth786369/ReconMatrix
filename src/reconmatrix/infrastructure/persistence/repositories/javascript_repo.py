"""Repositories for ``javascript_file`` (which collected URLs are JS files) and
``javascript_endpoint`` (LinkFinder/JSParser-equivalent extraction results).
"""

from __future__ import annotations

from sqlalchemy.orm import Session

from reconmatrix.core.domain.javascript_endpoint import JavascriptEndpoint
from reconmatrix.infrastructure.persistence.models import (
    JavascriptEndpointRecord,
    JavascriptFileRecord,
    URLRecord,
)


class JavascriptFileRepository:
    def __init__(self, session: Session, scan_id: str) -> None:
        self._session = session
        self._scan_id = scan_id

    def add(self, url_id: int) -> None:
        existing = (
            self._session.query(JavascriptFileRecord)
            .filter_by(scan_id=self._scan_id, url_id=url_id)
            .one_or_none()
        )
        if existing is None:
            self._session.add(JavascriptFileRecord(scan_id=self._scan_id, url_id=url_id))

    def list_urls(self) -> list[str]:
        rows = (
            self._session.query(URLRecord.raw_url)
            .join(JavascriptFileRecord, URLRecord.id == JavascriptFileRecord.url_id)
            .filter(JavascriptFileRecord.scan_id == self._scan_id)
            .all()
        )
        return [row[0] for row in rows]


class JavascriptEndpointRepository:
    def __init__(self, session: Session, scan_id: str) -> None:
        self._session = session
        self._scan_id = scan_id

    def upsert(self, endpoint: JavascriptEndpoint) -> int:
        existing = (
            self._session.query(JavascriptEndpointRecord)
            .filter_by(
                scan_id=self._scan_id,
                source_url=endpoint.source_url,
                endpoint=endpoint.endpoint,
            )
            .one_or_none()
        )
        if existing is None:
            record = JavascriptEndpointRecord(
                scan_id=self._scan_id,
                source_url=endpoint.source_url,
                endpoint=endpoint.endpoint,
                category=endpoint.category,
            )
            self._session.add(record)
            self._session.flush()
            return record.id
        return existing.id

    def list_all(self) -> list[JavascriptEndpoint]:
        records = (
            self._session.query(JavascriptEndpointRecord).filter_by(scan_id=self._scan_id).all()
        )
        return [
            JavascriptEndpoint(source_url=r.source_url, endpoint=r.endpoint, category=r.category)
            for r in records
        ]
