"""Regenerates the plain-text/JSON workspace views from the database.

The DB is the single source of truth (see docs/ARCHITECTURE.md section 1) — these files
are always derived from it, never written independently, which is what guarantees they
stay deduplicated and consistent with each other.
"""

from __future__ import annotations

import json

from reconmatrix.infrastructure.persistence.repositories.bundle import RepositoryBundle
from reconmatrix.infrastructure.workspace.next_stage import NextStageExporter
from reconmatrix.infrastructure.workspace.workspace import Workspace


class WorkspaceExporter:
    def __init__(self, workspace: Workspace, repos: RepositoryBundle) -> None:
        self._workspace = workspace
        self._repos = repos

    def export_all(self) -> None:
        self.export_subdomains()
        self.export_live_hosts()
        self.export_dns()
        self.export_ports()
        self.export_services()
        self.export_origin_ips()
        self.export_asn()
        self.export_technologies()
        self.export_waf()
        self.export_urls()
        self.export_classified_urls()
        self.export_directories()
        self.export_javascript()
        self.export_interesting()
        self.export_next_stage()

    def export_subdomains(self) -> None:
        names = sorted(s.name for s in self._repos.subdomains.list_all())
        self._write_lines("subdomains.txt", names)

    def export_live_hosts(self) -> None:
        urls = sorted(h.url for h in self._repos.hosts.list_all() if h.is_live)
        self._write_lines("live_hosts.txt", urls)

    def export_dns(self) -> None:
        dns_by_subdomain: dict[str, list[dict[str, object]]] = {}
        for subdomain in self._repos.subdomains.list_all():
            subdomain_id = self._repos.subdomains.get_id_by_name(subdomain.name)
            if subdomain_id is None:
                continue
            records = self._repos.dns.list_for_subdomain(subdomain_id)
            if records:
                dns_by_subdomain[subdomain.name] = [r.model_dump(mode="json") for r in records]
        self._write_json("dns_records.json", dns_by_subdomain)

    def export_ports(self) -> None:
        ports = self._repos.ports.list_all()
        lines = sorted(f"{p.ip_address}:{p.port_number}/{p.protocol.value}" for p in ports)
        self._write_lines("ports.txt", lines)

    def export_services(self) -> None:
        services = self._repos.services.list_all()
        lines = []
        for s in sorted(services, key=lambda s: (s.ip_address, s.port_number)):
            detail = " ".join(
                part
                for part in (s.service_name, s.product, s.version)
                if part
            )
            lines.append(f"{s.ip_address}:{s.port_number}/{s.protocol.value}\t{detail}")
        self._write_lines("services.txt", lines)

    def export_origin_ips(self) -> None:
        addresses = sorted(ip.address for ip in self._repos.ips.list_all())
        self._write_lines("origin_ips.txt", addresses)

    def export_asn(self) -> None:
        asn_by_ip = {
            ip.address: {
                "asn": ip.asn,
                "asn_org": ip.asn_org,
                "hosting_provider": ip.hosting_provider,
                "cloud_provider": ip.cloud_provider.value if ip.cloud_provider else None,
                "is_cdn": ip.is_cdn,
            }
            for ip in self._repos.ips.list_all()
        }
        self._write_json("asn.json", asn_by_ip)

    def export_technologies(self) -> None:
        by_host: dict[str, list[dict[str, object]]] = {}
        for tech in self._repos.technologies.list_all():
            by_host.setdefault(tech.host_url, []).append(
                tech.model_dump(mode="json", exclude={"host_url"})
            )
        self._write_json("technologies.json", by_host)

    def export_waf(self) -> None:
        by_host = {
            waf.host_url: {"name": waf.name, "detected": waf.detected}
            for waf in self._repos.waf.list_all()
        }
        self._write_json("waf.json", by_host)

    def export_urls(self) -> None:
        urls = sorted({u.raw_url for u in self._repos.urls.list_all()})
        self._write_lines("urls.txt", urls)

    def export_classified_urls(self) -> None:
        by_category: dict[str, list[str]] = {}
        for url in self._repos.urls.list_all():
            for category in url.categories:
                by_category.setdefault(category.value, []).append(url.normalized_url)
        for category_name in by_category:
            by_category[category_name].sort()
        self._write_json("classified_urls.json", by_category)

    def export_directories(self) -> None:
        urls = sorted(entry.url for entry in self._repos.directories.list_all())
        self._write_lines("directories.txt", urls)

    def export_javascript(self) -> None:
        js_urls = sorted(
            u.raw_url
            for u in self._repos.urls.list_all()
            if u.path.lower().endswith((".js", ".mjs"))
        )
        self._write_lines("javascript.txt", js_urls)

        endpoint_lines = sorted(
            f"{e.category}\t{e.endpoint}\t{e.source_url}"
            for e in self._repos.js_endpoints.list_all()
        )
        self._write_lines("javascript_endpoints.txt", endpoint_lines)

    def export_interesting(self) -> None:
        interesting_dir = self._workspace.stage_root / "interesting"
        interesting_dir.mkdir(parents=True, exist_ok=True)

        findings = self._repos.findings.list_all()
        payload = [f.model_dump(mode="json") for f in findings]
        (interesting_dir / "findings.json").write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n"
        )

        by_type: dict[str, list[str]] = {}
        for finding in findings:
            by_type.setdefault(finding.finding_type.value, []).append(finding.evidence)
        summary_lines = []
        for finding_type in sorted(by_type):
            summary_lines.append(f"## {finding_type}")
            summary_lines.extend(sorted(set(by_type[finding_type])))
            summary_lines.append("")
        (interesting_dir / "summary.txt").write_text("\n".join(summary_lines))

    def export_next_stage(self) -> None:
        """Generate the ``next-stage/`` handoff tree (tool-ready target lists). Delegated
        to :class:`NextStageExporter`; still DB-derived like every other export."""
        NextStageExporter(self._workspace, self._repos).export_all()

    def _write_lines(self, filename: str, lines: list[str]) -> None:
        content = "\n".join(lines)
        self._workspace.export_path(filename).write_text(content + "\n" if lines else "")

    def _write_json(self, filename: str, data: object) -> None:
        self._workspace.export_path(filename).write_text(
            json.dumps(data, indent=2, sort_keys=True, default=str) + "\n"
        )
