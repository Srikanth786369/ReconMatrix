"""Groups all repositories for one scan behind a single object — this is what
``ScanContext.repos`` gives plugins access to. Plugins query repos for whatever input
data they depend on; they never call another plugin directly.
"""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy.orm import Session

from reconmatrix.infrastructure.persistence.repositories.api_endpoint_repo import (
    ApiEndpointRepository,
)
from reconmatrix.infrastructure.persistence.repositories.checkpoint_repo import (
    CheckpointRepository,
)
from reconmatrix.infrastructure.persistence.repositories.cloud_asset_repo import (
    CloudAssetRepository,
)
from reconmatrix.infrastructure.persistence.repositories.cms_repo import CMSRepository
from reconmatrix.infrastructure.persistence.repositories.directory_repo import (
    DirectoryRepository,
)
from reconmatrix.infrastructure.persistence.repositories.dns_repo import DNSRecordRepository
from reconmatrix.infrastructure.persistence.repositories.finding_repo import (
    InterestingFindingRepository,
)
from reconmatrix.infrastructure.persistence.repositories.host_repo import HostRepository
from reconmatrix.infrastructure.persistence.repositories.ip_repo import IPAddressRepository
from reconmatrix.infrastructure.persistence.repositories.javascript_repo import (
    JavascriptEndpointRepository,
    JavascriptFileRepository,
)
from reconmatrix.infrastructure.persistence.repositories.osint_repo import OsintRepository
from reconmatrix.infrastructure.persistence.repositories.plugin_run_repo import (
    PluginRunRepository,
)
from reconmatrix.infrastructure.persistence.repositories.port_repo import PortRepository
from reconmatrix.infrastructure.persistence.repositories.scan_repo import ScanRepository
from reconmatrix.infrastructure.persistence.repositories.screenshot_repo import (
    ScreenshotRepository,
)
from reconmatrix.infrastructure.persistence.repositories.secret_repo import SecretRepository
from reconmatrix.infrastructure.persistence.repositories.service_repo import ServiceRepository
from reconmatrix.infrastructure.persistence.repositories.subdomain_repo import (
    SubdomainRepository,
)
from reconmatrix.infrastructure.persistence.repositories.technology_repo import (
    TechnologyRepository,
)
from reconmatrix.infrastructure.persistence.repositories.url_repo import URLRepository
from reconmatrix.infrastructure.persistence.repositories.waf_repo import WAFRepository
from reconmatrix.infrastructure.persistence.repositories.whois_repo import WhoisRepository


@dataclass(slots=True)
class RepositoryBundle:
    session: Session
    scan: ScanRepository
    subdomains: SubdomainRepository
    ips: IPAddressRepository
    cloud_assets: CloudAssetRepository
    hosts: HostRepository
    dns: DNSRecordRepository
    checkpoints: CheckpointRepository
    plugin_runs: PluginRunRepository
    ports: PortRepository
    services: ServiceRepository
    technologies: TechnologyRepository
    waf: WAFRepository
    cms: CMSRepository
    urls: URLRepository
    directories: DirectoryRepository
    js_files: JavascriptFileRepository
    js_endpoints: JavascriptEndpointRepository
    api_endpoints: ApiEndpointRepository
    findings: InterestingFindingRepository
    secrets: SecretRepository
    osint: OsintRepository
    screenshots: ScreenshotRepository
    whois: WhoisRepository
    scan_id: str = ""

    @classmethod
    def create(cls, session: Session, scan_id: str) -> RepositoryBundle:
        return cls(
            session=session,
            scan=ScanRepository(session),
            subdomains=SubdomainRepository(session, scan_id),
            ips=IPAddressRepository(session, scan_id),
            cloud_assets=CloudAssetRepository(session, scan_id),
            hosts=HostRepository(session, scan_id),
            dns=DNSRecordRepository(session, scan_id),
            checkpoints=CheckpointRepository(session, scan_id),
            plugin_runs=PluginRunRepository(session, scan_id),
            ports=PortRepository(session, scan_id),
            services=ServiceRepository(session, scan_id),
            technologies=TechnologyRepository(session, scan_id),
            waf=WAFRepository(session, scan_id),
            cms=CMSRepository(session, scan_id),
            urls=URLRepository(session, scan_id),
            directories=DirectoryRepository(session, scan_id),
            js_files=JavascriptFileRepository(session, scan_id),
            js_endpoints=JavascriptEndpointRepository(session, scan_id),
            api_endpoints=ApiEndpointRepository(session, scan_id),
            findings=InterestingFindingRepository(session, scan_id),
            secrets=SecretRepository(session, scan_id),
            osint=OsintRepository(session, scan_id),
            screenshots=ScreenshotRepository(session, scan_id),
            whois=WhoisRepository(session, scan_id),
            scan_id=scan_id,
        )

    def commit(self) -> None:
        self.session.commit()

    def rollback(self) -> None:
        self.session.rollback()
