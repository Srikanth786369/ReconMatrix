# `recon_export.json` — the recon → testing handoff

Every scan writes `next-stage/recon_export.json` for a **separate** testing framework
(APIHarvester, nuclei/sqlmap/ffuf drivers, …) to consume. ReconMatrix stays recon-only:
this file describes what was found and how far it can be trusted. It contains no attack
logic, and ReconMatrix never runs those tools.

Regenerate it from an existing scan without rescanning: `reconmatrix report <workspace>`.

## Guarantees

| Guarantee | How |
|---|---|
| **In scope only** | Every host, URL, API endpoint, JS file, and finding is re-checked against the scan's persisted scope (roots, wildcard roots, exclusions) at export time. Out-of-scope entries are dropped and counted in `scope.out_of_scope_dropped`. |
| **Versioned** | `schema` + `schema_version`. A new optional field bumps the minor version; renaming or removing a field bumps the major version. Consumers should check the major version. |
| **Deterministic** | Lists are sorted and de-duplicated, and the only timestamps are the scan's own. Two exports of the same database are byte-identical. |
| **Provenance and trust kept** | `sources` (which plugins saw it), `confidence`, `validation`, and `validation_reason` are preserved. |
| **Candidates are not targets** | `finding_candidates` holds unconfirmed pattern matches (401/403, redirects, soft 404s, unprobed). Use them only for manual review. |

## Format (schema_version 1.1)

```jsonc
{
  "schema": "reconmatrix.recon-export",
  "schema_version": "1.1",
  "generator": {"name": "reconmatrix-recon", "version": "0.1.0"},
  "scan": {"id": "…", "target": "example.com", "status": "completed",
           "started_at": "…", "finished_at": "…"},
  "scope": {
    "root_domains": ["example.com"],
    "wildcard_domains": ["example.com"],      // subdomains of these are in scope
    "excluded_patterns": ["*.internal.example.com"],
    "enforced": true,                          // false only if the DB has no stored scope
    "out_of_scope_dropped": 0
  },
  "hosts":   [{"url", "hostname", "ip_address", "status_code", "title", "is_live"}],
  "urls":    [{"url",          // canonical normalized form (dedup key)
               "observed",     // the raw URL as first seen
               "host", "status_code", "content_type",
               "parameters",   // query parameter names
               "categories", "sources"}],
  "parameterized_urls": [{"url", "parameters"}],
  "api_endpoints": [{"endpoint", "type", "method", "auth_indicator", "parameters",
                     "spec_version", "validation",   // 1.1: OpenAPI/Swagger version, candidate|confirmed
                     "status_code", "liveness", "confidence", "sources"}],
  "javascript_files": ["https://…/app.js"],
  "ports":    [{"ip", "port", "protocol"}],
  "services": [{"ip", "port", "service", "product", "version"}],
  "findings": [{"type", "url", "evidence", "severity", "confidence", "status_code",
                "validation": "confirmed", "validation_reason", "source"}],
  "finding_candidates": [ /* same shape, "validation": "candidate" */ ],
  "correlation": {                               // 1.1: cross-plugin asset relationship graph
    "nodes": [{"id", "type", "label"}],          // type: domain|subdomain|ip|host|url|js_file|api_endpoint|finding|cloud
    "edges": [{"source", "target", "relation", "evidence", "via"}],
    "node_counts": {"<type>": n}, "relation_counts": {"<relation>": n}
  }
}
```

Notes:

- `method` on API endpoints is an **inferred** default (GET for REST, POST for GraphQL), not
  an observed allow-list. `liveness` is `unknown` until the URL probe has seen the endpoint.
- Secret values never appear. Credential matches from JavaScript are stored masked
  (`sk_l…EF (30) #3b48a894`); the dedicated `secrets` data in `report.json` holds only
  masked values and hashes.
- `api_endpoints` now also carries endpoints from crawled OpenAPI/Swagger documents (with
  real methods, parameters, and `spec_version`) and GraphQL/WebSocket references. A documented
  path is a `candidate` until a probe confirms it; it is never labelled live on discovery.
- `correlation` edges are derived only from recorded evidence (a DNS record, a URL's host, a
  JS file's source, a finding's affected asset). Two assets are never linked by a shared CDN,
  cloud provider, or hostname pattern alone.
- `ports`/`services` are for IPs that in-scope hostnames resolved to, or IP/CIDR ranges the
  user explicitly authorized. Check ownership before
  testing shared/CDN IPs.

## Plain-text target lists

`next-stage/*.txt` (`sqlmap_targets.txt`, `dalfox_targets.txt`, `nuclei_targets.txt`,
`ffuf_*.txt`, `websocket.txt`, …) go through the same scope gate: any absolute URL whose host
is out of scope or excluded is dropped before writing.
