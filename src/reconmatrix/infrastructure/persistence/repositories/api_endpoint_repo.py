"""Repository for the ``api_endpoint`` table — normalized API routes discovered during
recon. Upsert key is ``(endpoint, method)``; a second sighting merges parameters and sources
and only ever *upgrades* validation/confidence (a confirmed observation never regresses to a
candidate)."""

from __future__ import annotations

from sqlalchemy.orm import Session

from reconmatrix.core.domain.api_endpoint import ApiEndpoint
from reconmatrix.infrastructure.persistence.models import ApiEndpointRecord


class ApiEndpointRepository:
    def __init__(self, session: Session, scan_id: str) -> None:
        self._session = session
        self._scan_id = scan_id

    def upsert(self, endpoint: ApiEndpoint) -> int:
        existing = (
            self._session.query(ApiEndpointRecord)
            .filter_by(scan_id=self._scan_id, endpoint=endpoint.endpoint, method=endpoint.method)
            .one_or_none()
        )
        if existing is None:
            record = ApiEndpointRecord(
                scan_id=self._scan_id,
                endpoint=endpoint.endpoint,
                host=endpoint.host,
                method=endpoint.method,
                api_type=endpoint.api_type,
                parameters_json=sorted(set(endpoint.parameters)),
                auth_indicator=endpoint.auth_indicator,
                spec_version=endpoint.spec_version,
                content_type=endpoint.content_type,
                source=endpoint.source,
                source_url=endpoint.source_url,
                status_code=endpoint.status_code,
                validation=endpoint.validation,
                in_scope=endpoint.in_scope,
                confidence=endpoint.confidence,
            )
            self._session.add(record)
            self._session.flush()
            return record.id
        existing.parameters_json = sorted(set(existing.parameters_json) | set(endpoint.parameters))
        existing.auth_indicator = existing.auth_indicator or endpoint.auth_indicator
        existing.spec_version = existing.spec_version or endpoint.spec_version
        existing.content_type = existing.content_type or endpoint.content_type
        existing.status_code = endpoint.status_code or existing.status_code
        if endpoint.source and endpoint.source not in existing.source:
            existing.source = (
                f"{existing.source},{endpoint.source}" if existing.source else endpoint.source
            )
        # Upgrade validation/confidence only.
        if endpoint.validation == "confirmed":
            existing.validation = "confirmed"
        existing.confidence = max(existing.confidence, endpoint.confidence)
        self._session.flush()
        return existing.id

    def list_all(self) -> list[ApiEndpoint]:
        records = self._session.query(ApiEndpointRecord).filter_by(scan_id=self._scan_id).all()
        return [
            ApiEndpoint(
                endpoint=r.endpoint,
                host=r.host,
                method=r.method,
                api_type=r.api_type,
                parameters=list(r.parameters_json or []),
                auth_indicator=r.auth_indicator,
                spec_version=r.spec_version,
                content_type=r.content_type,
                source=r.source,
                source_url=r.source_url,
                status_code=r.status_code,
                validation=r.validation,
                in_scope=r.in_scope,
                confidence=r.confidence,
            )
            for r in records
        ]
