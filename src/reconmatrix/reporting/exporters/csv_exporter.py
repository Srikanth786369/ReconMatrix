"""Writes a flat, combined attack-surface CSV for spreadsheet use — one row per asset
across every kind of thing the scan found, sharing a common column set."""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Any


def export_csv(data: dict[str, Any], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["kind", "name_or_url", "ip_address", "status_code", "title", "detail"])

        for subdomain in data["subdomains"]:
            sources = ",".join(sorted(subdomain.get("source_plugins", [])))
            writer.writerow(["subdomain", subdomain["name"], "", "", "", sources])

        for host in data["hosts"]:
            methods = ",".join(sorted(host.get("methods", [])))
            writer.writerow(
                [
                    "host",
                    host["url"],
                    host.get("ip_address") or "",
                    host.get("status_code") or "",
                    host.get("title") or "",
                    methods,
                ]
            )

        for port in data.get("ports", []):
            writer.writerow(
                [
                    "port",
                    f"{port['ip_address']}:{port['port_number']}/{port['protocol']}",
                    port["ip_address"],
                    "",
                    "",
                    port.get("state", ""),
                ]
            )

        for service in data.get("services", []):
            service_fields = (
                service.get("service_name"),
                service.get("product"),
                service.get("version"),
            )
            detail = " ".join(p for p in service_fields if p)
            writer.writerow(
                [
                    "service",
                    f"{service['ip_address']}:{service['port_number']}",
                    service["ip_address"],
                    "",
                    "",
                    detail,
                ]
            )

        for tech in data.get("technologies", []):
            detail = " ".join(p for p in (tech.get("name"), tech.get("version")) if p)
            writer.writerow(["technology", tech["host_url"], "", "", "", detail])

        for waf in data.get("waf", []):
            writer.writerow(["waf", waf["host_url"], "", "", "", waf.get("name") or ""])

        for url in data.get("urls", []):
            categories = ",".join(sorted(url.get("categories", [])))
            writer.writerow(
                ["url", url["raw_url"], "", url.get("status_code") or "", "", categories]
            )

        for directory in data.get("directories", []):
            writer.writerow(
                ["directory", directory["url"], "", directory.get("status_code") or "", "", ""]
            )

        for finding in data.get("findings", []):
            writer.writerow(
                [
                    "finding",
                    finding.get("url") or "",
                    "",
                    "",
                    "",
                    f"{finding['finding_type']}: {finding['evidence']}",
                ]
            )
