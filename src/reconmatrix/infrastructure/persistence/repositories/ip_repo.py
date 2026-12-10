"""Repository for the ``ip_address`` table and its ``subdomain_ip`` association."""

from __future__ import annotations

from sqlalchemy.orm import Session

from reconmatrix.core.domain.host import IPAddress
from reconmatrix.core.enums import CloudProvider
from reconmatrix.infrastructure.persistence.models import IPAddressRecord, SubdomainIPAssociation


class IPAddressRepository:
    def __init__(self, session: Session, scan_id: str) -> None:
        self._session = session
        self._scan_id = scan_id

    def upsert(self, ip: IPAddress) -> int:
        existing = (
            self._session.query(IPAddressRecord)
            .filter_by(scan_id=self._scan_id, address=ip.address)
            .one_or_none()
        )
        if existing is None:
            record = IPAddressRecord(
                scan_id=self._scan_id,
                address=ip.address,
                is_ipv6=ip.is_ipv6,
                asn=ip.asn,
                asn_org=ip.asn_org,
                hosting_provider=ip.hosting_provider,
                cloud_provider=ip.cloud_provider.value if ip.cloud_provider else None,
                is_cdn=ip.is_cdn,
                reverse_dns=ip.reverse_dns,
            )
            self._session.add(record)
            self._session.flush()
            return record.id
        existing.asn = ip.asn or existing.asn
        existing.asn_org = ip.asn_org or existing.asn_org
        existing.hosting_provider = ip.hosting_provider or existing.hosting_provider
        existing.is_cdn = existing.is_cdn or ip.is_cdn
        existing.reverse_dns = ip.reverse_dns or existing.reverse_dns
        if ip.cloud_provider:
            existing.cloud_provider = ip.cloud_provider.value
        self._session.flush()
        return existing.id

    def get_id_by_address(self, address: str) -> int | None:
        record = (
            self._session.query(IPAddressRecord)
            .filter_by(scan_id=self._scan_id, address=address)
            .one_or_none()
        )
        return record.id if record else None

    def link_subdomain(self, subdomain_id: int, ip_id: int) -> None:
        already_linked = (
            self._session.query(SubdomainIPAssociation)
            .filter_by(subdomain_id=subdomain_id, ip_id=ip_id)
            .one_or_none()
        )
        if already_linked is None:
            self._session.add(SubdomainIPAssociation(subdomain_id=subdomain_id, ip_id=ip_id))

    def list_all(self) -> list[IPAddress]:
        records = self._session.query(IPAddressRecord).filter_by(scan_id=self._scan_id).all()
        return [_to_domain(r) for r in records]


def _to_domain(record: IPAddressRecord) -> IPAddress:
    return IPAddress(
        address=record.address,
        is_ipv6=record.is_ipv6,
        asn=record.asn,
        asn_org=record.asn_org,
        hosting_provider=record.hosting_provider,
        cloud_provider=CloudProvider(record.cloud_provider) if record.cloud_provider else None,
        is_cdn=record.is_cdn,
        reverse_dns=record.reverse_dns,
    )
