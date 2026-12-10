"""Cross-plugin asset correlation — a shared relationship graph built from the facts each
plugin recorded, so results enrich common assets instead of sitting in disconnected tables.

Relationships are derived **only** from concrete shared evidence (a DNS record linking a
subdomain to an IP, a URL's host, a JS file's source URL for an extracted endpoint, a
finding's affected URL, …). Two assets are never linked just because they share a CDN, cloud
provider, hostname pattern, or a third-party reference — every edge carries the evidence and
the plugin/source it came from.

The output is a compact graph (nodes + typed edges) suitable for the JSON export and a small
report summary; it deliberately does not render a huge default HTML section.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit


@dataclass(slots=True)
class Node:
    id: str  # stable: "<type>:<identifier>"
    type: str  # domain | subdomain | ip | host | url | js_file | api_endpoint | finding | cloud
    label: str


@dataclass(slots=True)
class Edge:
    source: str  # node id
    target: str  # node id
    relation: str  # resolves_to / hosts / serves / extracted_from / documents / affects
    evidence: str
    via: str  # the plugin/source that established it


@dataclass(slots=True)
class CorrelationGraph:
    nodes: dict[str, Node] = field(default_factory=dict)
    edges: list[Edge] = field(default_factory=list)

    def node(self, node_type: str, identifier: str, label: str | None = None) -> str:
        nid = f"{node_type}:{identifier}"
        if nid not in self.nodes:
            self.nodes[nid] = Node(id=nid, type=node_type, label=label or identifier)
        return nid

    def edge(self, source: str, target: str, relation: str, evidence: str, via: str) -> None:
        if source == target:
            return
        self.edges.append(Edge(source, target, relation, evidence, via))

    def to_dict(self) -> dict[str, Any]:
        # Deterministic: nodes and edges sorted; duplicate edges collapsed.
        seen: set[tuple[str, str, str]] = set()
        edges: list[dict[str, Any]] = []
        for e in sorted(self.edges, key=lambda x: (x.source, x.relation, x.target, x.via)):
            key = (e.source, e.target, e.relation)
            if key in seen:
                continue
            seen.add(key)
            edges.append(
                {
                    "source": e.source,
                    "target": e.target,
                    "relation": e.relation,
                    "evidence": e.evidence,
                    "via": e.via,
                }
            )
        nodes = [
            {"id": n.id, "type": n.type, "label": n.label}
            for n in sorted(self.nodes.values(), key=lambda x: (x.type, x.id))
        ]
        counts: dict[str, int] = {}
        for node in nodes:
            counts[node["type"]] = counts.get(node["type"], 0) + 1
        rel_counts: dict[str, int] = {}
        for edge in edges:
            rel_counts[edge["relation"]] = rel_counts.get(edge["relation"], 0) + 1
        return {
            "nodes": nodes,
            "edges": edges,
            "node_counts": dict(sorted(counts.items())),
            "relation_counts": dict(sorted(rel_counts.items())),
        }


def _host_of(url: Any) -> str:
    return (urlsplit(str(url or "")).hostname or "").lower()


def build_correlation_graph(data: Mapping[str, Any]) -> dict[str, Any]:
    """Build the relationship graph from the collected scan ``data`` dict (the same dict the
    exporters read). Pure and deterministic."""
    g = CorrelationGraph()
    root_domains = {str(d).lower() for d in data.get("scope_root_domains") or []}
    for domain in sorted(root_domains):
        g.node("domain", domain)

    # Subdomains → their apex domain.
    for sub in data.get("subdomains") or []:
        name = str(sub.get("name") or "").lower()
        if not name:
            continue
        sub_id = g.node("subdomain", name)
        apex = _apex_for(name, root_domains)
        if apex:
            g.edge(g.node("domain", apex), sub_id, "has_subdomain", name, "subdomain-enum")

    # DNS records: subdomain → IP (A/AAAA) or → CNAME target.
    dns_by_sub: Mapping[str, Sequence[Mapping[str, Any]]] = data.get("dns_records") or {}
    for subdomain, records in dns_by_sub.items():
        sub_id = g.node("subdomain", str(subdomain).lower())
        for record in records:
            rtype = str(record.get("record_type") or "").upper()
            value = str(record.get("value") or "")
            if not value:
                continue
            if rtype in ("A", "AAAA"):
                g.edge(sub_id, g.node("ip", value), "resolves_to", f"{rtype} record", "dns")
            elif rtype == "CNAME":
                g.edge(sub_id, g.node("subdomain", value.lower().rstrip(".")),
                       "cname_to", "CNAME record", "dns")

    # Hosts (live HTTP services) → their subdomain and resolved IP.
    for host in data.get("hosts") or []:
        url = str(host.get("url") or "")
        if not url:
            continue
        host_id = g.node("host", url)
        hostname = _host_of(url)
        if hostname:
            g.edge(g.node("subdomain", hostname), host_id, "serves", "live HTTP host", "httpx")
        ip = host.get("ip_address")
        if ip:
            g.edge(host_id, g.node("ip", str(ip)), "hosted_on", "resolved IP", "httpx")

    # URLs → their host.
    for url in data.get("urls") or []:
        normalized = str(url.get("normalized_url") or url.get("raw_url") or "")
        hostname = _host_of(normalized)
        if not normalized or not hostname:
            continue
        url_id = g.node("url", normalized)
        g.edge(g.node("subdomain", hostname), url_id, "hosts", "collected URL",
               ",".join(url.get("source_plugins") or []) or "url-collection")

    # JS files and the endpoints extracted from them.
    for endpoint in data.get("javascript_endpoints") or []:
        source_url = str(endpoint.get("source_url") or "")
        value = str(endpoint.get("endpoint") or "")
        if not source_url or not value:
            continue
        js_id = g.node("js_file", source_url)
        g.edge(js_id, g.node("api_endpoint", value), "extracted_from",
               str(endpoint.get("category") or "endpoint"), "js-endpoints")

    # Normalized API endpoints → their documenting spec and host.
    for api in data.get("api_endpoints_discovered") or []:
        endpoint = str(api.get("endpoint") or "")
        if not endpoint:
            continue
        api_id = g.node("api_endpoint", endpoint)
        source_url = api.get("source_url")
        if source_url:
            g.edge(g.node("url", str(source_url)), api_id, "documents",
                   str(api.get("api_type") or "spec"), str(api.get("source") or "crawler"))
        host = _host_of(endpoint)
        if host:
            g.edge(api_id, g.node("subdomain", host), "on_host", "API endpoint host", "crawler")

    # Findings → the asset they affect.
    for finding in data.get("findings") or []:
        url = finding.get("url") or finding.get("evidence")
        hostname = _host_of(url)
        target = g.node("url", str(url)) if hostname else None
        if target is None:
            continue
        fid = g.node("finding", f"{finding.get('finding_type')}:{url}",
                     str(finding.get("finding_type")))
        g.edge(fid, target, "affects", str(finding.get("validation_reason") or "finding"),
               str(finding.get("source_plugin") or "finding"))

    # Cloud assets → their source reference (never inferred from provider alone).
    for asset in data.get("cloud_assets") or []:
        identifier = str(asset.get("url") or asset.get("identifier") or "")
        if not identifier:
            continue
        cloud_id = g.node("cloud", identifier,
                          f"{asset.get('provider')} {asset.get('asset_type')}")
        g.node("cloud", identifier)
        # Only an explicit exposure is a standalone node; linkage to a source asset would
        # require recorded provenance we don't infer from the provider.
        _ = cloud_id

    return g.to_dict()


def _apex_for(hostname: str, root_domains: set[str]) -> str | None:
    for root in root_domains:
        if hostname == root or hostname.endswith(f".{root}"):
            return root
    return None
