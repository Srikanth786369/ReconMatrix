"""Repository for the ``port`` table. Ports are keyed by IP, not by hostname — naabu/nmap
scan resolved IPs, so every lookup here goes through ``ip_address``.
"""

from __future__ import annotations

from collections import defaultdict

from sqlalchemy.orm import Session

from reconmatrix.core.domain.port import Port
from reconmatrix.core.enums import Protocol
from reconmatrix.infrastructure.persistence.models import IPAddressRecord, PortRecord


class PortRepository:
    def __init__(self, session: Session, scan_id: str) -> None:
        self._session = session
        self._scan_id = scan_id

    def upsert(self, port: Port, ip_id: int) -> int:
        existing = (
            self._session.query(PortRecord)
            .filter_by(ip_id=ip_id, port_number=port.port_number, protocol=port.protocol.value)
            .one_or_none()
        )
        if existing is None:
            record = PortRecord(
                scan_id=self._scan_id,
                ip_id=ip_id,
                port_number=port.port_number,
                protocol=port.protocol.value,
                state=port.state,
                source_plugin=port.source_plugin,
            )
            self._session.add(record)
            self._session.flush()
            return record.id
        existing.state = port.state
        self._session.flush()
        return existing.id

    def get_id(self, ip_id: int, port_number: int, protocol: Protocol = Protocol.TCP) -> int | None:
        record = (
            self._session.query(PortRecord)
            .filter_by(ip_id=ip_id, port_number=port_number, protocol=protocol.value)
            .one_or_none()
        )
        return record.id if record else None

    def list_all(self) -> list[Port]:
        rows = (
            self._session.query(PortRecord, IPAddressRecord.address)
            .join(IPAddressRecord, PortRecord.ip_id == IPAddressRecord.id)
            .filter(PortRecord.scan_id == self._scan_id)
            .all()
        )
        return [
            Port(
                ip_address=address,
                port_number=record.port_number,
                protocol=Protocol(record.protocol),
                state=record.state,
                source_plugin=record.source_plugin,
            )
            for record, address in rows
        ]

    def list_open_ports_by_ip(self) -> dict[str, list[int]]:
        """IP address -> sorted open port numbers, for nmap's ``prepare()``."""
        grouped: dict[str, list[int]] = defaultdict(list)
        for port in self.list_all():
            grouped[port.ip_address].append(port.port_number)
        return {ip: sorted(set(ports)) for ip, ports in grouped.items()}
