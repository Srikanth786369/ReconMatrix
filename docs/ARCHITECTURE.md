# ReconMatrix Recon — Architecture Design

## Context

The working directory is empty — this is a greenfield build. The goal of this phase is **only** to design the architecture (per the user's explicit instruction: "Only after the architecture is approved should implementation begin"). No code will be written yet. This document is the deliverable to review and approve.

Design targets driving every decision below: recon-only scope (no scanning/exploitation tools), commercial-grade output quality, <2GB RAM, resumable/checkpointed execution, no zombie processes, clean-architecture layering, and a self-contained HTML report under 20MB.

---

## 1. Architecture Overview

Layered / Clean Architecture, four layers, dependencies point inward only:

```
┌──────────────────────────────────────────────────────────┐
│  Interface Layer        cli/  reporting/                  │
│  (Typer CLI, Rich UI, Jinja2 report generator)             │
├──────────────────────────────────────────────────────────┤
│  Application Layer      application/                       │
│  (pipeline orchestrator, plugin base/registry, services:    │
│   normalizer, deduplicator, classifier, scope matcher)      │
├──────────────────────────────────────────────────────────┤
│  Domain Layer           core/domain/                        │
│  (Pydantic models: Subdomain, Host, Port, URL, ... —        │
│   pure data + validation, zero I/O, zero third-party deps)   │
├──────────────────────────────────────────────────────────┤
│  Infrastructure Layer   infrastructure/  plugins/            │
│  (SQLAlchemy persistence, workspace/file I/O, subprocess     │
│   execution, optional external API clients, tool plugins)    │
└──────────────────────────────────────────────────────────┘
```

Rules:
- Domain models never import from application/infrastructure.
- Plugins (infrastructure) never call each other — only the orchestrator (application) sequences them.
- Repositories are the only code that touches SQLAlchemy; everything else talks to Pydantic domain models.
- The DB (SQLite, one file per workspace) is the single source of truth. All `.txt`/`.json`/`.csv` workspace outputs are **generated exports** of the DB, not independently written — this is what guarantees "never store duplicates" and consistent normalization everywhere.

---

## 2. Folder Structure

```
reconmatrix-recon/
├── pyproject.toml                 # Python 3.12+, Typer/Rich/Pydantic/SQLAlchemy/Jinja2 deps
├── README.md
├── LICENSE
├── src/reconmatrix/
│   ├── __main__.py
│   ├── cli/
│   │   ├── app.py                 # Typer root app
│   │   ├── commands/{scan,resume,report,plugins,config}.py
│   │   └── ui.py                  # Rich progress bars, tables, live status
│   ├── core/
│   │   ├── domain/                # Pydantic models — pure, no I/O
│   │   │   ├── target.py          # Target, Scope
│   │   │   ├── subdomain.py
│   │   │   ├── host.py            # Host, IPAddress
│   │   │   ├── port.py  service.py
│   │   │   ├── url.py             # URL, URLCategory enum
│   │   │   ├── endpoint.py        # classified interesting endpoints
│   │   │   ├── technology.py  dns_record.py  certificate.py
│   │   │   ├── whois.py  waf.py  screenshot.py  finding.py
│   │   ├── enums.py  events.py  exceptions.py
│   ├── application/
│   │   ├── pipeline/
│   │   │   ├── stage.py           # Stage + dependency DAG definition
│   │   │   ├── orchestrator.py    # PipelineEngine: schedules stages/plugins
│   │   │   ├── scheduler.py       # concurrency limits, resource backpressure
│   │   │   └── checkpoint.py      # resume/state tracking
│   │   ├── plugins/
│   │   │   ├── base.py            # Plugin ABC: prepare/run/parse/report
│   │   │   ├── registry.py
│   │   │   ├── process_runner.py  # asyncio subprocess, timeout, retry, streaming
│   │   │   └── result.py
│   │   ├── services/
│   │   │   ├── normalizer.py      # URL/domain/IP canonicalization
│   │   │   ├── deduplicator.py
│   │   │   ├── classifier.py      # URL → category rule engine
│   │   │   ├── scope_matcher.py
│   │   │   └── enrichment.py      # ASN/cloud/CDN heuristics, cross-plugin merge
│   │   └── use_cases/{run_scan,resume_scan,generate_report}.py
│   ├── infrastructure/
│   │   ├── persistence/
│   │   │   ├── db.py  models.py   # SQLAlchemy engine + ORM (mirrors domain, mapped by repos)
│   │   │   ├── repositories/{subdomain,host,port,service,url,dns,tech,waf,screenshot,whois,finding}_repo.py
│   │   │   └── migrations/        # Alembic
│   │   ├── workspace/
│   │   │   ├── workspace.py       # workspace dir layout, path management
│   │   │   └── exporters.py       # writes txt/json views from DB (never the reverse)
│   │   ├── external_apis/         # optional, all behind one interface
│   │   │   ├── base.py
│   │   │   └── {shodan,censys,virustotal,securitytrails,netcraft,dnsdumpster}.py
│   │   ├── logging/{setup.py, metrics.py}   # structured logs + performance.json
│   │   └── config/{settings.py, defaults.toml}
│   ├── plugins/                   # one file per external tool (or in-process rule pass)
│   │   ├── subdomain/{assetfinder,subfinder,findomain,amass,crtsh}.py
│   │   ├── dns/{dnsx,dig}.py
│   │   ├── http/httpx_probe.py
│   │   ├── whois/{whois_plugin,ip_enrichment}.py
│   │   ├── ports/naabu.py
│   │   ├── services/nmap.py
│   │   ├── tech/whatweb.py
│   │   ├── waf/wafw00f.py
│   │   ├── urls/{gau,waybackurls,waymore,katana,url_classifier,
│   │   │         interesting_finding_detector}.py
│   │   ├── directories/feroxbuster.py
│   │   ├── javascript/js_endpoints.py
│   │   └── screenshots/gowitness.py
│   └── reporting/
│       ├── generator.py
│       ├── templates/ (base.html, report.html, partials/, static/css+js)
│       └── exporters/{html,json,csv,markdown}_exporter.py
├── tests/{unit,integration,fixtures}/
└── docs/
```

---

## 3. Plugin System

Every external tool is an isolated plugin implementing a 4-method lifecycle:

```python
class Plugin(ABC):
    name: str
    stage: PipelineStage
    requires_binary: str            # e.g. "subfinder" — checked in prepare()
    input_from: list[str]           # data this plugin reads from repos (not other plugins)
    timeout_seconds: int
    max_retries: int = 2

    def prepare(self, ctx: ScanContext) -> Command: ...          # build argv, validate binary/config
    async def run(self, cmd: Command) -> RawOutput: ...           # execute, stream to raw/ log
    def parse(self, raw: RawOutput) -> Iterator[DomainModel]:...  # streaming parse, never load all in RAM
    def report(self, parsed: Iterator[DomainModel], repos) -> None: ...  # upsert via repositories (dedup happens here)
```

**Key rule — plugins never call each other.** If naabu needs live hosts, its `prepare()` queries `HostRepository`, not the httpx plugin. This keeps plugins independently testable and lets the orchestrator be the single authority over ordering/concurrency.

**Process execution & safety** (`process_runner.py`):
- `asyncio.create_subprocess_exec(..., start_new_session=True)` — own process group per tool, so a timeout/cancel can `os.killpg()` the whole group. No orphans.
- Per-plugin timeout via `asyncio.wait_for`; retry with exponential backoff only on transient failures (non-zero exit from network hiccup), not on "tool not installed."
- stdout/stderr streamed line-by-line to `workspace/raw/<plugin>.log` — never buffered fully in memory (critical for gau/waybackurls/katana which can emit millions of lines).
- Global `Scheduler` bounds total concurrent subprocesses via a semaphore sized from CPU count and a configurable RAM ceiling; heavy tools (feroxbuster, katana) get a lower per-tool concurrency weight.
- SIGINT handler sets a cancellation event → orchestrator cancels in-flight tasks, kills process groups, flushes checkpoint, exits — no partial zombie state.

**Missing tools:** `prepare()` checks the binary exists on `$PATH`; if missing, the plugin is marked `skipped` (not failed) and the pipeline continues — the framework never hard-fails because one recon tool isn't installed.

---

## 4. Database Schema (SQLite via SQLAlchemy, one file per workspace)

```
scan(id, target, scope_json, started_at, finished_at, status, config_snapshot_json)

subdomain(id, scan_id, name UNIQUE(scan_id,name), source_plugins_json, first_seen, tags_json)
dns_record(id, subdomain_id FK, record_type, value, ttl)

ip_address(id, scan_id, address UNIQUE(scan_id,address), is_ipv6, asn, asn_org,
            hosting_provider, cloud_provider, is_cdn)
subdomain_ip(subdomain_id FK, ip_id FK)              -- M2M

host(id, scan_id, subdomain_id FK NULL, ip_id FK, is_live, status_code, title,
     redirect_chain_json, headers_json, methods_json, response_time_ms)

port(id, scan_id, ip_id FK, port_number, protocol, state, source_plugin,
     UNIQUE(ip_id,port_number,protocol))
service(id, port_id FK, service_name, product, version, banner, source_plugin)

certificate(id, scan_id, host_id FK, subject, issuer, san_json, not_before, not_after, is_expired)
technology(id, scan_id, host_id FK, name, category, version, source_plugin)
waf(id, scan_id, host_id FK, name, detected)

url(id, scan_id, raw_url, normalized_url UNIQUE(scan_id,normalized_url), scheme, host, path,
    query_keys_json, status_code, content_type, content_length, source_plugins_json, first_seen)
url_category(url_id FK, category)                    -- M2M enum: admin/login/api/graphql/... (multi-tag)

directory(id, scan_id, url, status_code, content_length, source_plugin)   -- feroxbuster
javascript_file(id, scan_id, url_id FK)
interesting_finding(id, scan_id, url_id FK NULL, finding_type, evidence, note)  -- git/.env/backup exposure artifacts
screenshot(id, scan_id, host_id FK, file_path, status)
whois_record(id, scan_id, domain, registrar, created_date, expiry_date, raw_json)

plugin_run(id, scan_id, plugin_name, stage, status, started_at, finished_at,
           exit_code, retries, error_message, output_lines)      -- audit + perf
checkpoint(scan_id, stage, plugin_name, status, updated_at)      -- resume support
```

`UNIQUE` constraints on `(scan_id, normalized_url)`, `(scan_id, name)`, `(scan_id, address)`, `(ip_id, port, protocol)` enforce "never store duplicates" as a DB invariant — repositories use upsert (`INSERT ... ON CONFLICT DO UPDATE source_plugins_json`), so re-discovery by a second tool merges provenance instead of duplicating rows.

---

## 5. Data Models

Domain layer = Pydantic v2 models mirroring the schema above 1:1 (`Subdomain`, `Host`, `IPAddress`, `Port`, `Service`, `URL`, `URLCategory`, `Technology`, `Certificate`, `WAFResult`, `WhoisRecord`, `InterestingFinding`, `Screenshot`). These are what plugins `parse()` return and what repositories accept — SQLAlchemy ORM rows are an implementation detail hidden behind the repository interfaces, so the rest of the codebase never imports SQLAlchemy directly.

`URLCategory` enum covers: `admin, login, logout, register, forgot_password, auth, api, rest, graphql, swagger, upload, download, search, payment, redirect, callback, webhook, static, javascript, image, css, media, robots, sitemap, interesting`. The classifier (`services/classifier.py`) is a rule table (path/keyword/extension regexes) run once per URL as a stage, tagging multiple categories per URL where applicable.

---

## 6. Execution Pipeline (DAG, not strictly linear)

```
Scope ──┬─────────────────────────────────────────────► WHOIS/DNS-Intel (whois, dig)
        └─► Subdomain Enum (assetfinder, subfinder, findomain, amass, crt.sh — all concurrent)
                 └─► DNS Resolution (dnsx)
                        ├─► IP Enrichment (whois-per-IP → ASN org / hosting / cloud / CDN)
                        ├─► Live Host Detection (httpx)
                        │        ├─► Service Detection (nmap)              ◄─ needs Port Discovery too
                        │        ├─► WAF Detection (wafw00f)
                        │        ├─► Technology Detection (WhatWeb)
                        │        ├─► URL Collection (gau, waybackurls, waymore, katana — concurrent)
                        │        │        ├─► Directory Discovery (feroxbuster, capped concurrency)
                        │        │        ├─► JS Discovery (extension filter + in-process endpoint extraction)
                        │        │        └─► URL Classification + Interesting-Asset Detection
                        │        └─► Screenshot Capture (gowitness)
                        └─► Port Discovery (naabu)
                                 └─► Service Detection
                                          └─────────────────────────────────────────────┐
                                                                                        ▼
                                                                              Report Generation
```

The orchestrator models stages as a DAG keyed by data dependency (not call dependency — a stage depends on *repository data* another stage produced, never on another plugin directly). Independent branches (WHOIS+DNS-intel vs subdomain enum; WAF/Tech/Screenshots vs URL Collection) run concurrently. Checkpointing is per-plugin: after `report()` commits, `checkpoint` table marks it done; `reconmatrix scan --resume` skips completed plugins unless `--force`. IP enrichment is its own stage (not folded into WHOIS/DNS-Intel) because it depends on `dnsx` having resolved IPs first — WHOIS/DNS-Intel intentionally has no such dependency so it can run concurrently with subdomain enumeration.

---

## 7. CLI, Config, Reporting, Performance (brief)

- **CLI (Typer):** `reconmatrix scan <target>` is the only command a user needs — prompts (or flags) for target + scope, everything else automatic. Supporting commands: `resume`, `report regenerate`, `plugins list/doctor` (checks installed binaries), `config show`.
- **Config:** Pydantic Settings, layered — `defaults.toml` → optional `~/.reconmatrix/config.toml` → CLI flags → env vars for API keys (`RECONMATRIX_SHODAN_KEY`, etc). Every external API client implements the same optional interface; absent key ⇒ provider silently skipped, framework works with zero keys.
- **Reporting:** A single-page **dashboard** — `report.html` is a small self-contained *shell* (inlined vanilla-JS app + CSS + a tiny boot payload of scan meta and precomputed chart aggregates), and each heavy per-section table (URLs, hosts, findings, …) is written to its own `reports/data/<section>.js` shard. The shell renders the dashboard/charts instantly from the boot payload and lazy-loads a shard only when the user navigates to that section (via an injected `<script>` tag, which — unlike `fetch()` — works over `file://`). This keeps `report.html` a fixed ~75KB regardless of scan size (a 12k-URL scan previously produced a 4MB+ single-page report), trivially honouring the 20MB budget, and gives professional-product UX: a left-sidebar section tree, dashboard cards + pie/bar charts, per-section search/filter/sort/pagination, a screenshot gallery, and derived intelligence views (security-header posture, SPF/DMARC/DKIM email posture, cloud/ASN grouping, subdomain-takeover fingerprints, category-derived API/GraphQL/Swagger/login/admin/upload/git/env views). All scan-derived strings are unicode-escaped into the shards so a hostile title/header can neither break out of the `<script>` context nor inject markup. Screenshots/raw output are **referenced by relative path**, never embedded. Chart colours come from a validated colourblind-safe palette (light + dark, `data-theme` toggle). `report.json/csv/md` are generated from the same DB queries for consistency.
- **Technology detection** is multi-source and merged: httpx's `-tech-detect` fingerprints, WhatWeb, and header/cookie inference (Server, X-Powered-By, generator, framework cookies, CDN headers) are combined at report time into one row per technology with a **confidence score** derived from source count, version presence, and host spread.
- **Performance/reliability:** streaming parse + batched DB writes keep RAM bounded; `performance.json` records per-plugin timing/memory/retries; structured JSON logs in `logs/`; Ctrl+C triggers graceful shutdown (kill process groups → flush checkpoint → exit non-zero).

## 8. Key Design Rationale

- **SQLite over Postgres/other:** zero external service, single portable file lives inside the workspace, more than sufficient concurrency/scale for recon-sized data, and gives free ACID upsert semantics for the dedup invariant.
- **asyncio over threads/multiprocessing:** the workload is subprocess-I/O-bound (waiting on external binaries), so asyncio gives cheap high concurrency without GIL contention — actual CPU work happens in child processes anyway.
- **Pydantic (domain) separate from SQLAlchemy (persistence):** repository pattern keeps the domain layer testable without a DB and lets ORM details change without touching plugins/services.
- **Plugins never call plugins:** single responsibility + independent unit testing + the orchestrator remains the only place execution order/concurrency/failure policy is decided — a failing tool can't cascade into another's logic.
- **DAG stages instead of a strict linear list:** several branches (WHOIS, WAF, screenshots, tech detection) have no data dependency on each other and can run in parallel, directly satisfying "run independent stages concurrently whenever safe."
- **Static Jinja2+vanilla-JS report instead of an SPA:** no build tooling, one self-contained file, offline-usable, trivially kept under the 20MB budget by referencing rather than embedding heavy artifacts.
- **Binary-missing = skip, not fail:** the framework must remain useful even when a user hasn't installed every optional tool (e.g., no `amass`), matching "works perfectly without API keys" spirit extended to optional binaries too.
- **Accuracy over quantity — a single validation seam:** every URL enters through one hygiene pipeline (`application/services/ingest_filter`) and every liveness/exposure verdict is decided by one engine (`application/services/url_validation`). No plugin writes a High-severity finding the probe data does not support.

## 9. Validation & False-Positive Elimination

The report contains only validated findings; a discovery becomes a finding only after it survives these seams:

- **URL de-mangling (ingest_filter):** raw collector output is HTML-entity-decoded (`&quot;`/`&amp;`/`&#39;` via a semicolon-required whitelist — never `html.unescape`, which corrupts params like `&sect=1`), split at merge boundaries so two concatenated URLs (`…/blog/&quot;https://cdn…`) never share one row, and trimmed of surrounding punctuation (balanced-bracket aware, so `/wiki/Example_(disambiguation)` survives). Each resulting URL is normalized + host-validated independently; scheme-bearing lines that yield nothing go to a separate parser-failure channel. `iter_clean_urls` yields 0..n URLs per line; `clean_url` is the back-compatible single-URL view.
- **Liveness classification (url_validation):** one status→bucket map (`alive`/`redirect`/`unauthorized`/`forbidden`/`dead`/`unknown`) that all plugins and aggregations share. Dead (404/410/5xx) is never reported as live surface.
- **Report-time false-positive filter (aggregations.filter_false_positive_findings):** re-checks two claim classes against stored probe metadata (no re-fetch). *File-existence* claims (`.env`/`.git`/backup/config) are kept only when a real downloadable file is confirmed (401/403 still count — the file is there). *Public-resource* claims (cloud-storage buckets found by URL match) are held to the stricter `confirms_public_resource` bar — live-and-readable only, so a **403/404/dead bucket is never High** and never inflates the risk score. Sources that already validated the body (`sensitive-files`, `cloud-buckets`) are trusted as-is.
- **Sensitive-file / exposure content validation (exposure_rules.is_exposed):** a `200` that returns the HTML app-shell is not an exposed file. Severity is content-driven: `robots.txt`/`sitemap.xml`/`security.txt` → Info, `crossdomain.xml` → Low, raised only when the body reveals something sensitive.

Because the filtered finding set is computed once in `generator._collect`, the risk score, every export format, and the stat counters all see the identical validated data.

---

## Next Step (after approval)

Scaffold `pyproject.toml` + folder tree, implement domain models, the plugin base/registry, process runner, and one full vertical slice (subdomain enum → DNS resolution → live hosts, e2e through to a minimal report) before filling in the remaining ~20 tool plugins.
