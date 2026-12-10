"""Repository for the ``service`` table — banner/version detail attached to a port."""

from __future__ import annotations

from sqlalchemy.orm import Session

from reconmatrix.core.domain.port import Port
from reconmatrix.core.domain.service import Service
from reconmatrix.core.enums import Protocol
from reconmatrix.infrastructure.persistence.models import (
    IPAddressRecord,
    PortRecord,
    ServiceRecord,
)


class ServiceRepository:
    def __init__(self, session: Session, scan_id: str) -> None:
        self._session = session
        self._scan_id = scan_id

    def upsert(self, service: Service, port_id: int) -> int:
        existing = (
            self._session.query(ServiceRecord)
            .filter_by(port_id=port_id, source_plugin=service.source_plugin)
            .one_or_none()
        )
        if existing is None:
            record = ServiceRecord(
                port_id=port_id,
                service_name=service.service_name,
                product=service.product,
                version=service.version,
                banner=service.banner,
                source_plugin=service.source_plugin,
            )
            self._session.add(record)
            self._session.flush()
            return record.id
        existing.service_name = service.service_name or existing.service_name
        existing.product = service.product or existing.product
        existing.version = service.version or existing.version
        existing.banner = service.banner or existing.banner
        self._session.flush()
        return existing.id

    def list_all(self) -> list[Service]:
        rows = (
            self._session.query(ServiceRecord, PortRecord, IPAddressRecord.address)
            .join(PortRecord, ServiceRecord.port_id == PortRecord.id)
            .join(IPAddressRecord, PortRecord.ip_id == IPAddressRecord.id)
            .filter(PortRecord.scan_id == self._scan_id)
            .all()
        )
        return [
            Service(
                ip_address=address,
                port_number=port.port_number,
                protocol=Protocol(port.protocol),
                service_name=service.service_name,
                product=service.product,
                version=service.version,
                banner=service.banner,
                source_plugin=service.source_plugin,
            )
            for service, port, address in rows
        ]


def port_domain_from_record(record: PortRecord, ip_address: str) -> Port:
    return Port(
        ip_address=ip_address,
        port_number=record.port_number,
        protocol=Protocol(record.protocol),
        state=record.state,
        source_plugin=record.source_plugin,
    )
