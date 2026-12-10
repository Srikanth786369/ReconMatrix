"""Repository for the ``host`` table (live-host probe results)."""

from __future__ import annotations

from sqlalchemy.orm import Session

from reconmatrix.core.domain.host import Host
from reconmatrix.infrastructure.persistence.models import HostRecord


class HostRepository:
    def __init__(self, session: Session, scan_id: str) -> None:
        self._session = session
        self._scan_id = scan_id

    def upsert(self, host: Host) -> int:
        existing = (
            self._session.query(HostRecord)
            .filter_by(scan_id=self._scan_id, url=host.url)
            .one_or_none()
        )
        if existing is None:
            record = HostRecord(
                scan_id=self._scan_id,
                url=host.url,
                subdomain_name=host.subdomain_name,
                ip_address=host.ip_address,
                is_live=host.is_live,
                status_code=host.status_code,
                title=host.title,
                redirect_chain_json=host.redirect_chain,
                headers_json=host.headers,
                methods_json=sorted(host.methods),
                response_time_ms=host.response_time_ms,
            )
            self._session.add(record)
            self._session.flush()
            return record.id
        existing.is_live = host.is_live
        existing.status_code = host.status_code or existing.status_code
        existing.title = host.title or existing.title
        existing.redirect_chain_json = host.redirect_chain or existing.redirect_chain_json
        existing.headers_json = host.headers or existing.headers_json
        existing.methods_json = sorted(set(existing.methods_json) | host.methods)
        existing.response_time_ms = host.response_time_ms or existing.response_time_ms
        self._session.flush()
        return existing.id

    def get_id_by_url(self, url: str) -> int | None:
        record = (
            self._session.query(HostRecord).filter_by(scan_id=self._scan_id, url=url).one_or_none()
        )
        if record is None:
            # Tolerate a trailing-slash mismatch: whatweb/wafw00f normalize the target to
            # ``https://host/`` while httpx stores ``https://host``. Without this, their
            # results silently fail to map to a host and are dropped (the "WhatWeb Items=0"
            # bug — really data loss, not just a wrong count).
            alternate = url.rstrip("/") if url.endswith("/") else url + "/"
            record = (
                self._session.query(HostRecord)
                .filter_by(scan_id=self._scan_id, url=alternate)
                .one_or_none()
            )
        return record.id if record else None

    def list_all(self) -> list[Host]:
        records = self._session.query(HostRecord).filter_by(scan_id=self._scan_id).all()
        return [
            Host(
                url=r.url,
                subdomain_name=r.subdomain_name,
                ip_address=r.ip_address,
                is_live=r.is_live,
                status_code=r.status_code,
                title=r.title,
                redirect_chain=r.redirect_chain_json,
                headers=r.headers_json,
                methods=set(r.methods_json),
                response_time_ms=r.response_time_ms,
            )
            for r in records
        ]
