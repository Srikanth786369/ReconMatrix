"""SQLAlchemy ORM schema (see docs/ARCHITECTURE.md section 4).

These are persistence-layer implementation details — the rest of the codebase never
imports from this module directly; it goes through the domain models (core/domain) and
the repositories (infrastructure/persistence/repositories), which map between the two.

Unique constraints below are what make "never store duplicates" a database-enforced
invariant rather than a convention: repositories upsert on these keys, merging
``source_plugins`` provenance instead of inserting a second row.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, ForeignKey, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from reconmatrix.infrastructure.persistence.db import Base


class ScanRecord(Base):
    __tablename__ = "scan"

    id: Mapped[str] = mapped_column(primary_key=True)
    target: Mapped[str]
    scope_json: Mapped[dict[str, Any]] = mapped_column(JSON)
    started_at: Mapped[datetime]
    finished_at: Mapped[datetime | None] = mapped_column(default=None)
    status: Mapped[str]
    config_snapshot_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)


class SubdomainRecord(Base):
    __tablename__ = "subdomain"
    __table_args__ = (UniqueConstraint("scan_id", "name"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan.id"))
    name: Mapped[str]
    source_plugins_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    first_seen: Mapped[datetime]
    tags_json: Mapped[list[str]] = mapped_column(JSON, default=list)

    dns_records: Mapped[list[DNSRecordRecord]] = relationship(back_populates="subdomain")


class DNSRecordRecord(Base):
    __tablename__ = "dns_record"
    __table_args__ = (UniqueConstraint("subdomain_id", "record_type", "value"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    subdomain_id: Mapped[int] = mapped_column(ForeignKey("subdomain.id"))
    record_type: Mapped[str]
    value: Mapped[str]
    ttl: Mapped[int | None] = mapped_column(default=None)

    subdomain: Mapped[SubdomainRecord] = relationship(back_populates="dns_records")


class IPAddressRecord(Base):
    __tablename__ = "ip_address"
    __table_args__ = (UniqueConstraint("scan_id", "address"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan.id"))
    address: Mapped[str]
    is_ipv6: Mapped[bool] = mapped_column(default=False)
    asn: Mapped[int | None] = mapped_column(default=None)
    asn_org: Mapped[str | None] = mapped_column(default=None)
    hosting_provider: Mapped[str | None] = mapped_column(default=None)
    cloud_provider: Mapped[str | None] = mapped_column(default=None)
    is_cdn: Mapped[bool] = mapped_column(default=False)
    reverse_dns: Mapped[str | None] = mapped_column(default=None)


class CloudAssetRecord(Base):
    __tablename__ = "cloud_asset"
    __table_args__ = (UniqueConstraint("scan_id", "provider", "asset_type", "identifier"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan.id"))
    provider: Mapped[str]
    asset_type: Mapped[str]
    identifier: Mapped[str]
    url: Mapped[str | None] = mapped_column(default=None)
    region: Mapped[str | None] = mapped_column(default=None)
    owner: Mapped[str | None] = mapped_column(default=None)
    hostname: Mapped[str | None] = mapped_column(default=None)
    exposure: Mapped[str] = mapped_column(default="unknown")
    permissions_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    discovery_method: Mapped[str] = mapped_column(default="unknown")
    status_code: Mapped[int | None] = mapped_column(default=None)
    source_plugin: Mapped[str]


class SubdomainIPAssociation(Base):
    __tablename__ = "subdomain_ip"

    subdomain_id: Mapped[int] = mapped_column(ForeignKey("subdomain.id"), primary_key=True)
    ip_id: Mapped[int] = mapped_column(ForeignKey("ip_address.id"), primary_key=True)


class HostRecord(Base):
    __tablename__ = "host"
    __table_args__ = (UniqueConstraint("scan_id", "url"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan.id"))
    url: Mapped[str]
    subdomain_name: Mapped[str | None] = mapped_column(default=None)
    ip_address: Mapped[str | None] = mapped_column(default=None)
    is_live: Mapped[bool] = mapped_column(default=True)
    status_code: Mapped[int | None] = mapped_column(default=None)
    title: Mapped[str | None] = mapped_column(default=None)
    redirect_chain_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    headers_json: Mapped[dict[str, str]] = mapped_column(JSON, default=dict)
    methods_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    response_time_ms: Mapped[float | None] = mapped_column(default=None)


class PortRecord(Base):
    __tablename__ = "port"
    __table_args__ = (UniqueConstraint("ip_id", "port_number", "protocol"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan.id"))
    ip_id: Mapped[int] = mapped_column(ForeignKey("ip_address.id"))
    port_number: Mapped[int]
    protocol: Mapped[str] = mapped_column(default="tcp")
    state: Mapped[str] = mapped_column(default="open")
    source_plugin: Mapped[str]


class ServiceRecord(Base):
    __tablename__ = "service"
    __table_args__ = (UniqueConstraint("port_id", "source_plugin"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    port_id: Mapped[int] = mapped_column(ForeignKey("port.id"))
    service_name: Mapped[str | None] = mapped_column(default=None)
    product: Mapped[str | None] = mapped_column(default=None)
    version: Mapped[str | None] = mapped_column(default=None)
    banner: Mapped[str | None] = mapped_column(default=None)
    source_plugin: Mapped[str]


class CertificateRecord(Base):
    __tablename__ = "certificate"

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan.id"))
    host_id: Mapped[int] = mapped_column(ForeignKey("host.id"))
    subject: Mapped[str]
    issuer: Mapped[str]
    san_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    not_before: Mapped[datetime | None] = mapped_column(default=None)
    not_after: Mapped[datetime | None] = mapped_column(default=None)
    is_expired: Mapped[bool] = mapped_column(default=False)


class TechnologyRecord(Base):
    __tablename__ = "technology"
    __table_args__ = (UniqueConstraint("host_id", "name", "source_plugin"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan.id"))
    host_id: Mapped[int] = mapped_column(ForeignKey("host.id"))
    name: Mapped[str]
    category: Mapped[str | None] = mapped_column(default=None)
    version: Mapped[str | None] = mapped_column(default=None)
    source_plugin: Mapped[str]


class CMSRecord(Base):
    __tablename__ = "cms"
    __table_args__ = (UniqueConstraint("scan_id", "host_id", "cms_name"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan.id"))
    host_id: Mapped[int] = mapped_column(ForeignKey("host.id"))
    cms_name: Mapped[str]
    confidence: Mapped[int] = mapped_column(default=0)
    detection_methods_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    version: Mapped[str | None] = mapped_column(default=None)
    details_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)


class WAFRecord(Base):
    __tablename__ = "waf"
    __table_args__ = (UniqueConstraint("scan_id", "host_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan.id"))
    host_id: Mapped[int] = mapped_column(ForeignKey("host.id"))
    name: Mapped[str | None] = mapped_column(default=None)
    detected: Mapped[bool] = mapped_column(default=False)


class URLRecord(Base):
    __tablename__ = "url"
    __table_args__ = (UniqueConstraint("scan_id", "normalized_url"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan.id"))
    raw_url: Mapped[str]
    normalized_url: Mapped[str]
    scheme: Mapped[str]
    host: Mapped[str]
    path: Mapped[str]
    query_keys_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    status_code: Mapped[int | None] = mapped_column(default=None)
    content_type: Mapped[str | None] = mapped_column(default=None)
    content_length: Mapped[int | None] = mapped_column(default=None)
    title: Mapped[str | None] = mapped_column(default=None)
    server: Mapped[str | None] = mapped_column(default=None)
    redirect_location: Mapped[str | None] = mapped_column(default=None)
    response_time_ms: Mapped[float | None] = mapped_column(default=None)
    favicon_hash: Mapped[str | None] = mapped_column(default=None)
    content_hash: Mapped[str | None] = mapped_column(default=None)
    technologies_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    is_alive: Mapped[bool | None] = mapped_column(default=None)
    source_plugins_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    first_seen: Mapped[datetime]
    last_seen: Mapped[datetime]


class URLCategoryAssociation(Base):
    __tablename__ = "url_category"

    url_id: Mapped[int] = mapped_column(ForeignKey("url.id"), primary_key=True)
    category: Mapped[str] = mapped_column(primary_key=True)


class DirectoryRecord(Base):
    __tablename__ = "directory"
    __table_args__ = (UniqueConstraint("scan_id", "url"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan.id"))
    url: Mapped[str]
    status_code: Mapped[int | None] = mapped_column(default=None)
    content_length: Mapped[int | None] = mapped_column(default=None)
    source_plugin: Mapped[str]


class JavascriptFileRecord(Base):
    __tablename__ = "javascript_file"
    __table_args__ = (UniqueConstraint("scan_id", "url_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan.id"))
    url_id: Mapped[int] = mapped_column(ForeignKey("url.id"))


class JavascriptEndpointRecord(Base):
    __tablename__ = "javascript_endpoint"
    __table_args__ = (UniqueConstraint("scan_id", "source_url", "endpoint"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan.id"))
    source_url: Mapped[str]
    endpoint: Mapped[str]
    category: Mapped[str]


class ApiEndpointRecord(Base):
    __tablename__ = "api_endpoint"
    # Same endpoint + method from different sources is one record (evidence merged).
    __table_args__ = (UniqueConstraint("scan_id", "endpoint", "method"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan.id"))
    endpoint: Mapped[str]
    host: Mapped[str] = mapped_column(default="")
    method: Mapped[str] = mapped_column(default="GET")
    api_type: Mapped[str] = mapped_column(default="REST")
    parameters_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    auth_indicator: Mapped[bool] = mapped_column(default=False)
    spec_version: Mapped[str | None] = mapped_column(default=None)
    content_type: Mapped[str | None] = mapped_column(default=None)
    source: Mapped[str] = mapped_column(default="")
    source_url: Mapped[str | None] = mapped_column(default=None)
    status_code: Mapped[int | None] = mapped_column(default=None)
    validation: Mapped[str] = mapped_column(default="candidate")
    in_scope: Mapped[bool] = mapped_column(default=True)
    confidence: Mapped[int] = mapped_column(default=50)


class InterestingFindingRecord(Base):
    __tablename__ = "interesting_finding"
    __table_args__ = (UniqueConstraint("scan_id", "finding_type", "evidence"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan.id"))
    url_id: Mapped[int | None] = mapped_column(ForeignKey("url.id"), default=None)
    finding_type: Mapped[str]
    evidence: Mapped[str]
    note: Mapped[str | None] = mapped_column(default=None)
    source_plugin: Mapped[str]
    # Added after v0.1.0 scans existed — nullable so _add_missing_columns can migrate old DBs.
    # ``url`` keeps the finding's own URL even when it never entered the URL inventory
    # (url_id is then NULL, which previously lost the URL on read-back).
    url: Mapped[str | None] = mapped_column(default=None)
    severity: Mapped[str | None] = mapped_column(default=None)
    confidence: Mapped[int | None] = mapped_column(default=None)
    status_code: Mapped[int | None] = mapped_column(default=None)


class SecretRecord(Base):
    __tablename__ = "secret"
    __table_args__ = (UniqueConstraint("scan_id", "secret_type", "value_hash"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan.id"))
    secret_type: Mapped[str]
    masked_value: Mapped[str]
    value_hash: Mapped[str]
    confidence: Mapped[int] = mapped_column(default=0)
    severity: Mapped[str] = mapped_column(default="medium")
    source: Mapped[str]
    line_number: Mapped[int | None] = mapped_column(default=None)
    # Surrounding-code excerpt (raw secret redacted); nullable so the auto-migration in
    # db.py can add it to older scan DBs without data loss.
    snippet: Mapped[str | None] = mapped_column(default=None)
    source_plugin: Mapped[str]


class ScreenshotRecord(Base):
    __tablename__ = "screenshot"
    __table_args__ = (UniqueConstraint("scan_id", "host_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan.id"))
    host_id: Mapped[int] = mapped_column(ForeignKey("host.id"))
    file_path: Mapped[str]
    status: Mapped[str] = mapped_column(default="captured")
    ocr_text: Mapped[str | None] = mapped_column(default=None)
    ocr_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)


class OsintEntryRecord(Base):
    __tablename__ = "osint_entry"
    __table_args__ = (UniqueConstraint("scan_id", "kind", "value"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan.id"))
    kind: Mapped[str]
    value: Mapped[str]
    handle: Mapped[str | None] = mapped_column(default=None)
    source: Mapped[str]
    source_plugin: Mapped[str]


class WhoisRecordRecord(Base):
    __tablename__ = "whois_record"
    __table_args__ = (UniqueConstraint("scan_id", "domain"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan.id"))
    domain: Mapped[str]
    registrar: Mapped[str | None] = mapped_column(default=None)
    created_date: Mapped[datetime | None] = mapped_column(default=None)
    expiry_date: Mapped[datetime | None] = mapped_column(default=None)
    name_servers_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    raw_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)


class PluginRunRecord(Base):
    __tablename__ = "plugin_run"

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan.id"))
    plugin_name: Mapped[str]
    stage: Mapped[str]
    status: Mapped[str]
    started_at: Mapped[datetime]
    finished_at: Mapped[datetime | None] = mapped_column(default=None)
    exit_code: Mapped[int | None] = mapped_column(default=None)
    retries: Mapped[int] = mapped_column(default=0)
    error_message: Mapped[str | None] = mapped_column(default=None)
    output_lines: Mapped[int] = mapped_column(default=0)


class CheckpointRecord(Base):
    __tablename__ = "checkpoint"
    __table_args__ = (UniqueConstraint("scan_id", "stage", "plugin_name"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan.id"))
    stage: Mapped[str]
    plugin_name: Mapped[str]
    status: Mapped[str]
    updated_at: Mapped[datetime]
