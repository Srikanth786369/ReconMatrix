# ReconMatrix Recon

[![CI](https://github.com/Srikanth786369/ReconMatrix/actions/workflows/ci.yml/badge.svg)](https://github.com/Srikanth786369/ReconMatrix/actions/workflows/ci.yml)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-Srikanth%20T-0A66C2?logo=linkedin&logoColor=white)](https://www.linkedin.com/in/srikanth786369/)

A professional attack-surface framework built for bug bounty, delivered in **two
independent stages**: a recon-only discovery core and a separate, opt-in
vulnerability-scanning pass. It is focused on giving professional bug hunters and ethical
hackers the cleanest possible attack surface, then letting them run focused vulnerability
checks against it. Given a target (`example.com` or `*.example.com`), Stage 1 orchestrates
the best open-source recon tools into one pipeline and produces clean, deduplicated,
structured results and a searchable HTML report.

- **Stage 1 - Recon (`reconmatrix-01`, also aliased `reconmatrix`): recon-only.** It never
  runs nuclei, sqlmap, ghauri, commix, dalfox, nikto, ssrfmap, xsstrike, arjun,
  paramspider, or any fuzzing/exploitation tool. Its only job is building the
  highest-quality attack surface.
- **Stage 2 - Vulnerability scanning (`reconmatrix-02`): separate and opt-in.** It consumes
  Stage 1's handoff export and runs focused vulnerability scanners against the discovered
  surface. You invoke it deliberately, against authorized, in-scope targets only.

## Stage 1: Recon (`reconmatrix-01`)

The full multi-stage recon pipeline is implemented: passive subdomain enumeration
(subfinder, assetfinder, findomain, amass, crt.sh), WHOIS/DNS intelligence plus
ASN/cloud/CDN enrichment (whois, dig, dnsx), live-host detection (httpx), technology
detection (WhatWeb), WAF detection (wafw00f), port/service discovery (naabu, nmap), URL
collection and classification (gau, waybackurls, waymore, katana), directory brute force
(feroxbuster), JavaScript endpoint extraction, screenshots (gowitness), and an
interesting-asset rule engine (admin panels, devops tools, database consoles, cloud
storage buckets, exposed `.git`/`.env`/backups, and more).

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full design (layered
architecture, plugin system, database schema, execution pipeline, and design rationale)
that this implementation follows.

## The recon report

Every Stage 1 scan produces a self-contained dashboard at `reports/report.html`. Open it in any
browser, no server needed. It is a professional single-page console with a left-sidebar
section tree (Dashboard, Subdomains, DNS, Origin IPs, ASN, Cloud, Live Hosts, Ports,
Services, Technologies, WAF, Directories, URLs, JavaScript, Screenshots, Interesting
Findings, API/GraphQL/Swagger/Login/Admin/Upload views, Sensitive Files, Git/Env exposure,
Email Security, Security Headers, Subdomain Takeover, WHOIS, Plugin Status, Performance,
Exports), a headline dashboard of stat cards and charts, and per-section search, filters,
sorting, pagination, and CSV export.

The report scales. `report.html` stays a fixed ~75KB shell regardless of scan size: heavy
tables (a scan can collect tens of thousands of URLs) are written to `reports/data/*.js`
shards and loaded on demand only when you open that section, so the report never embeds
huge JSON, never embeds screenshots (they are referenced by path), and stays well under
20MB. `report.json`, `report.csv`, and `report.md` are generated alongside as
machine-readable exports.

## Quick start

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

reconmatrix scan example.com
```

The tool works with zero API keys and skips any optional external tool that isn't
installed on `$PATH` (checked via `reconmatrix plugins doctor`).

For a full Linux setup (external tools, `PATH`, API keys, scope rules, finding tiers,
scan limits, troubleshooting) see [`INSTALL.md`](INSTALL.md), or run
`scripts/setup_linux.sh`. Downstream tools should consume
`next-stage/recon_export.json` ([format](docs/RECON_EXPORT.md)).

## Stage 2: Vulnerability scanning (`reconmatrix-02`)

Stage 2 is a separate, opt-in pass that imports Stage 1's handoff export
(`next-stage/recon_export.json`) and runs focused vulnerability scanners against the
surface Stage 1 discovered. It is never triggered by a recon scan: you run it deliberately.

```bash
reconmatrix-02 scan example.com
```

A shared rate governor and a per-scanner concurrency cap keep it polite, and every scanner
skips itself cleanly when its binary is missing or its target bucket is empty. Light
built-in probes run first so the vulnerability report carries findings early, then the
heavier external scanners run.

**Built-in probes (pure Python, always available):**

- CORS misconfiguration (reflected origins, credentialed wildcards)
- JWT inspection (weak handling such as the `none` algorithm and other token weaknesses)
- Open redirect (unvalidated redirect parameters)
- GraphQL introspection exposure

**External scanners (used when their binary is on `$PATH`):**

- `nuclei`: template-based vulnerability and misconfiguration detection
- `dalfox`: cross-site scripting (XSS)
- `sqlmap`: SQL injection

Stage 2 writes its own vulnerability database plus an HTML and JSON report, with findings
banded by severity. Findings are triage signal for where to start manual testing, ranked
by severity, not automatic confirmed-vulnerability verdicts. Run Stage 2 only against
targets you are authorized and in scope to test.

## Design principles

- **Recon core is recon-only**: Stage 1 does no scanning, exploitation, payloads, or
  fuzzing beyond directory discovery. All active testing is isolated in the opt-in Stage 2.
- **Clean architecture**: domain models never depend on infrastructure; plugins never
  call other plugins; the orchestrator is the sole authority over execution order.
- **Data quality first**: every subdomain, IP, and URL is normalized, canonicalized, and
  deduplicated via database-level uniqueness constraints, never left to convention.
- **Resumable and bounded**: checkpointed per plugin, streaming parsers, capped
  concurrency and memory (<2GB target), graceful shutdown with no orphan processes.

## Ethical use

ReconMatrix is a tool for authorized security work only: bug bounty programs within scope,
and engagements you have explicit permission to test. Stage 1 recon is non-intrusive, and
scope enforcement is never relaxed by any scan mode. **Stage 2 performs active vulnerability
testing**, so run it only against targets you are explicitly authorized and in scope to
test. Always respect program scope and the law. The author does not condone unauthorized
use.

## About

ReconMatrix is built and maintained by **Srikanth T**, a security researcher and
professional bug bounty hunter focused on attack-surface discovery and reconnaissance
tooling for ethical hackers.

[![LinkedIn](https://img.shields.io/badge/LinkedIn-Srikanth%20T-0A66C2?logo=linkedin&logoColor=white)](https://www.linkedin.com/in/srikanth786369/)

- **Author:** Srikanth T
- **LinkedIn:** [linkedin.com/in/srikanth786369](https://www.linkedin.com/in/srikanth786369/)

Feedback, issues, and pull requests are welcome.

## License

MIT. See [LICENSE](LICENSE).
