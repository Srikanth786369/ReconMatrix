# Installing ReconMatrix Recon

## Supported platforms

| | |
|---|---|
| OS | Linux. Verified on Pop!_OS 24.04 LTS (Ubuntu 24.04 base). Other Debian/Ubuntu derivatives should work the same; other distros need the equivalent packages. |
| Python | **3.12 or newer** (`requires-python = ">=3.12"`). Verified on 3.12.3. |
| Go | Only needed to install the Go-based recon tools. Verified with Go 1.22.2. |

The process runner uses POSIX process groups (`os.killpg`, `start_new_session`), so
Windows is not supported natively. Use WSL2.

## Quick setup (recommended)

```bash
cd ReconMatrix-Recon
scripts/setup_linux.sh               # venv + deps + tool check + validation
scripts/setup_linux.sh --with-tests  # ...and run the test suite
scripts/setup_linux.sh --with-pdf    # ...also install the optional PDF exporter (reportlab)
```

The script is safe to rerun. It reuses an existing `.venv`, never uses `sudo`, never
touches `~/.reconmatrix/` or scan workspaces, and never starts a scan.

## Manual setup

### 1. System prerequisites (required)

```bash
sudo apt update
sudo apt install python3.12 python3.12-venv python3-pip git
```

### 2. Virtual environment + Python dependencies (required)

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip setuptools wheel
python -m pip install -e ".[dev]"        # add ,pdf for PDF reports: ".[dev,pdf]"
```

`pyproject.toml` is the single source of dependency truth. There is no `requirements.txt`
and no lockfile.

| Group | Packages |
|---|---|
| Runtime (required) | typer, rich, pydantic, pydantic-settings, sqlalchemy, alembic, jinja2, tldextract, dnspython, structlog, psutil, pyyaml, esprima |
| `dev` extra | pytest, pytest-asyncio, pytest-cov, ruff, mypy |
| `pdf` extra (optional) | reportlab. Without it, `report.pdf` is skipped and every other format still works. |

> **Copied a project from another machine?** Don't reuse its `.venv`. Its interpreter
> symlinks point at the old system. Move it aside (`mv .venv .venv.old`) and recreate it.

### 3. External recon tools (all optional)

Every external tool is optional. When a binary is missing from `$PATH`, its plugin is
recorded as **skipped** and the rest of the pipeline continues. Install whichever you want.

**Go tools.** Install these, then put the Go bin directory on `PATH`:

```bash
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest   # needs: sudo apt install libpcap-dev
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/tomnomnom/assetfinder@latest
go install github.com/tomnomnom/waybackurls@latest
go install github.com/lc/gau/v2/cmd/gau@latest
go install github.com/sensepost/gowitness@latest
go install github.com/rverton/webanalyze/cmd/webanalyze@latest
go install github.com/owasp-amass/amass/v4/...@master

# ~/.bashrc (or ~/.zshrc)
export PATH="$PATH:$(go env GOPATH)/bin"     # usually $HOME/go/bin
```

**apt / pipx tools:**

```bash
sudo apt install dnsutils whois nmap whatweb feroxbuster tesseract-ocr
pipx install wafw00f
pipx install waymore
# findomain: download the release binary from https://github.com/findomain/findomain/releases
```

`reconmatrix doctor --fix` prints the install command for each missing tool.

| Plugin | Binary | Pipeline stage |
|---|---|---|
| subfinder, assetfinder, findomain, amass | same name | Subdomain enumeration |
| crtsh | none (HTTP to crt.sh) | Subdomain enumeration |
| whois | `whois` (falls back to RDAP over HTTP) | WHOIS/DNS intel |
| dig | `dig` | WHOIS/DNS intel |
| dnsx | `dnsx` | DNS resolution |
| httpx, httpx-url-probe | `httpx` (**ProjectDiscovery's**, not the Python package) | Live hosts / URL probe |
| whatweb, webanalyze | same name | Technology detection |
| wafw00f | `wafw00f` | WAF detection |
| naabu / nmap | `naabu` / `nmap` | Ports / services |
| gau, waybackurls, waymore, katana | same name | URL collection |
| feroxbuster | `feroxbuster` | Directory discovery |
| gowitness / screenshot-ocr | `gowitness` / `tesseract` | Screenshots / OCR |
| All other plugins (cloud, CMS, JS, secrets, exposure, robots, OSINT, classifiers) | none, pure Python | various |

`whois` is optional for both the `whois` and `ip-enrichment` plugins, which fall back to
RDAP over HTTP without it. The tools below appear in the `doctor` table as **optional
extras**, and no plugin runs them: rustscan, masscan, linkfinder, secretfinder, trufflehog,
gitleaks, wpscan. By
design, ReconMatrix also never runs vulnerability or exploitation tools such as nuclei,
dalfox, interactsh-client, gf, or unfurl, so those are not needed.

## Configuration

ReconMatrix works with zero configuration. Settings are layered in this order:

1. Packaged defaults (`src/reconmatrix/infrastructure/config/defaults.toml`)
2. `~/.reconmatrix/config.toml` (optional, user-created)
3. Environment variables `RECONMATRIX_*`, with `__` for nesting
4. CLI flags

Inspect the effective configuration with `reconmatrix config show`.

Optional API keys (none are required):

| Provider | Environment variable |
|---|---|
| SecurityTrails | `RECONMATRIX_API_KEYS__SECURITYTRAILS_KEY` |
| Shodan | `RECONMATRIX_API_KEYS__SHODAN_KEY` |
| VirusTotal | `RECONMATRIX_API_KEYS__VIRUSTOTAL_KEY` |
| Censys | `RECONMATRIX_API_KEYS__CENSYS_ID`, `RECONMATRIX_API_KEYS__CENSYS_SECRET` |
| GitHub | `GITHUB_TOKEN` (or `RECONMATRIX_API_KEYS__GITHUB_TOKEN`) |

Other useful variables: `RECONMATRIX_WORKSPACE_BASE_DIR` (default `./reconmatrix-output`,
relative to the directory you run from) and `RECONMATRIX_SCAN_MODE` (`fast`/`normal`/`deep`).

### Scan limits

| Setting | Default | Effect |
|---|---|---|
| `concurrency.fanout_budget_seconds` | `900` | Wall-clock budget for the per-host fan-out plugins (feroxbuster, nmap, gowitness), scaled by mode: FAST ×0.5, DEEP ×3. Once it is spent, no new host starts. In-flight hosts finish, and the plugin run records how many hosts were not scanned. `0` = unlimited. |
| `concurrency.max_concurrent_processes` | `10` | Global subprocess concurrency (`0` = auto from CPU/RAM). |
| `feroxbuster.max_hosts`, `cms.max_hosts`, … | see `reconmatrix config show` | Per-plugin host caps. |
| `crawl.enabled` / `crawl.max_depth` / `crawl.max_requests` / `crawl.time_budget_seconds` | `true` / `2` / `400` / `180` | Recursive crawler: on/off, link-hop depth, total request budget, and wall-clock budget (requests + time scaled by mode). `crawl.max_response_bytes` caps each fetch (1.5 MB). |
| `scope.max_ip_expansion` | `1024` | Largest authorized CIDR expanded to individual seed IPs; bigger ranges are scanned natively by naabu. |
| `cloud.deadline_seconds` / `cloud.probe_timeout_seconds` / `cloud.max_concurrent_probes` | `150` / `6.0` / `16` | Cloud-bucket discovery: overall wall-clock deadline (scaled by mode; `0` = unlimited), per-probe ceiling that also bounds DNS, and probe concurrency. Candidates beyond the deadline are recorded as not-scanned (partial results kept). |

Why the deadline matters: cloud-bucket discovery runs **in-process** (no subprocess), so it
has no subprocess timeout. Before the deadline, a slow network could make it run for tens of
minutes (observed: 36 min). With the deadline its worst case is `deadline + one probe
ceiling` (~150 s + ~8 s in NORMAL mode), and whatever answered is kept.

**Partial results on timeout:** the archive URL tools (`gau`, `waymore`, `waybackurls`) and
the crawler stream/write results as they go, so a run cut short by its timeout keeps what it
already collected instead of discarding everything. The plugin status shows `partial
result: timed out, kept N item(s)` with a reproduce-it hint.

**Skip reasons:** every skipped plugin records *why* — a missing tool (`binary not found on
$PATH: X`) or no eligible input (e.g. `no live hosts detected (httpx found none)`). The scan
summary groups skips (expected) separately from failures (unexpected), and the report's
Plugin Status section shows the reason per plugin.

Without a budget, feroxbuster alone could run ⌈25 hosts ÷ 2⌉ × 180 s ≈ **39 minutes** in
NORMAL mode, the dominant cause of long scans. With the default budget, its worst case is
about 18 minutes (900 s budget + one 180 s per-host timeout). A host that hits its own
timeout keeps the paths it already found.

Example: `RECONMATRIX_CONCURRENCY__FANOUT_BUDGET_SECONDS=0 reconmatrix scan example.com`.

Per-user state lives in `~/.reconmatrix/` (`config.toml`, `plugins.json` for
enable/disable). Scan data lives in each workspace's `reconmatrix.db` (SQLite). Nothing is
written inside the installed package.

## Usage

```bash
source .venv/bin/activate

reconmatrix --version                    # or -V
reconmatrix doctor                       # environment, tools, API keys (exit 1 on errors)
reconmatrix doctor --fix                 # + OS-appropriate install commands (printed, never run)
reconmatrix plugins list                 # registered plugins and enabled state
reconmatrix scan                         # interactive Scope Wizard (in a terminal)
reconmatrix scan example.com --yes       # non-interactive with defaults (CI/scripts)
reconmatrix scan example.com --yes --exclude '*.internal.example.com' --mode deep
reconmatrix scan 'a.com, b.com, 10.0.0.0/24' --yes   # multiple targets + an IP/CIDR scope
reconmatrix scan --scope-file targets.txt --yes      # one target per line (# comments ok)
reconmatrix resume <target> <scan_id> --workspace-dir <dir>
reconmatrix report <workspace_dir>       # regenerate all reports from the DB (no rescan)
reconmatrix stats  <workspace_dir>
python -m reconmatrix --help             # same CLI, module form
```

Only scan targets you are authorized to test.

### `reconmatrix doctor`

Results are graded **ok / info / warn / error**.
- **error:** something ReconMatrix needs is broken (Python < 3.12, a missing or too-old
  Python dependency, invalid configuration, an unwritable workspace, or a non-ProjectDiscovery
  `httpx` first on PATH). Doctor exits with status 1.
- **warn:** something works but may misbehave, such as two different executables with the
  same name on PATH, or the Go bin directory missing from PATH.
- **info:** optional recommendations (PDF extra, venv, raw-socket capability for naabu).

A missing recon tool is never an error; its plugin is just skipped. `--fix` detects the OS
and package manager (apt, dnf, pacman, zypper, apk, brew) and prints commands for you to
review. It never installs anything itself.

### Scope and exclusions

- **Accepted targets** (CLI argument, `--scope-file`, or `--config`): a bare domain
  (`example.com`), a wildcard (`*.example.com`), a **URL** (`https://drmcet.ac.in/path` →
  host `drmcet.ac.in`; scheme/port/path are dropped — the scope is always the host, never a
  path, so a URL never widens scope), an IP (`1.2.3.4`, IPv6 too), or a CIDR range
  (`10.0.0.0/24`). Internationalized names are IDNA-encoded. Subdomains of a domain target
  are in scope. A URL and its bare-domain form dedupe to one scan.
- **Multiple targets:** pass a comma/space list as the argument, or `--scope-file <file>`
  (**one entry per line**, `#` comments and blank lines allowed; a malformed line is one
  reported error, not several, and never discards the valid entries). Each domain runs as
  its own isolated scan (its own workspace); all IP/CIDR ranges run as one additional IP
  scan. One target failing never stops the others — a combined `scan_index.json` records
  every unit's outcome.
- **IP/CIDR scope:** only ranges you explicitly supply are scanned. A range up to
  `scope.max_ip_expansion` (default 1024) is expanded to individual IPs for the IP-native
  plugins (naabu/nmap); a larger range is passed to naabu as the CIDR itself, never
  pre-expanded. A resolved IP is **never** promoted to a scannable scope on its own.
  Domain-only plugins (subdomain enum, whois, archive URL collection) skip cleanly for an
  IP scope.
- **Rejected with a clear error:** single-label names and otherwise malformed strings. An
  invalid entry in a list/file is skipped (reported) without discarding the valid ones.
- **Possible typos** (an unknown public suffix such as `instore.co.in1`) produce a warning. The
  wizard offers the fix (`did you mean instore.co.in?`), and lab names like `*.test` still work.
- `--exclude` takes host globs. An excluded or out-of-scope host is **never stored**, so it is
  never probed, crawled, reported, or exported. This is enforced in the URL repository that
  every plugin writes through, and again in every `next-stage/` export. Dropped URLs are
  counted in `logs/scan.log` (`out_of_scope_urls_dropped`).
- In the wizard, the first prompt accepts a menu number (1 domain, 2 wildcard, 3 multiple,
  4 scope file) **or** the domain itself. Invalid answers are re-asked; they no longer abort.
- **Network traffic:** subdomain enumeration and archive URL collection are passive (they
  query third-party sources). DNS resolution, HTTP probing, crawling, directory discovery,
  port scanning, and screenshots send traffic to the target.

### Findings: what is reported where

| Tier | Report section | Scored? |
|---|---|---|
| Confirmed and security-relevant (probe or content check passed, severity above INFO) | **Interesting Findings** | yes |
| Confirmed but informational (a normal robots.txt / security.txt / manifest, login pages) | **Informational** | no |
| Unvalidated candidates (filename/keyword match, 401/403, redirect, soft 404, unprobed) | **Unvalidated Candidates**, with the reason | no |

- **Required evidence:** a file-existence claim (`.env`, backup, `.git`, config) needs a real,
  non-HTML file; a public-bucket claim needs a readable listing; any other claim (admin panel,
  API docs, …) needs a `2xx`. A 403 never confirms an exposure.
- **Content-based severity:** a cross-domain policy file is LOW only when it grants `*`.
- **No inflation:** the risk score uses confirmed findings and secrets only. Raw
  URL/subdomain counts never raise it.
- **Masked secrets:** secret values are masked everywhere (HTML, JSON, exports, logs).
  JavaScript credential matches are stored masked with a short fingerprint. The LLM JS bundles
  contain raw script bodies, so they are written `0600`.

### Report output

`<workspace>/reports/`: `report.html` (open it directly), `report.json`, `.csv`, `.md`,
`.xml`, `.pdf` (with the pdf extra), and `performance.json`.

`<workspace>/next-stage/`: target lists for downstream tools, `recon_export.json` (the
versioned, scope-enforced handoff; see [docs/RECON_EXPORT.md](docs/RECON_EXPORT.md)), and
`llm_context.md` plus `llm_js_bundle_*.js`. Large JS files are split into labelled parts and
never truncated.

In the HTML report, each table's **Copy** button copies one field (URLs, IPs, subdomains,
endpoints, …), de-duplicated, one per line. **CSV** exports every column. Error responses
(403/404/5xx) are shown by default and can be hidden from the table's filter bar.

### Resume

`Ctrl+C` cancels cleanly and kills every child process. `reconmatrix resume <target>
<scan_id>` skips checkpointed plugins and re-checks plugins that were skipped for a missing
tool, so a tool installed since then is picked up.

## Tests

```bash
source .venv/bin/activate
python -m pytest -q              # full suite. Offline: no network, no real tools needed.
ruff check src tests
mypy src
scripts/e2e_synthetic.sh         # offline end-to-end scan (see below)
python scripts/benchmark.py      # offline crawler performance benchmark (mock fixtures)
```

`scripts/e2e_synthetic.sh` runs the real `reconmatrix scan` inside an isolated network
namespace (`unshare -rn`, so no traffic can leave the machine) against the reserved domain
`reconmatrix-e2e.test`. Stand-in tools replay `tests/fixtures`, and the script checks the
reports, scope enforcement, URL splitting, and failure isolation. It refuses to run if it
cannot create the isolated namespace. The report-logic tests in
`tests/unit/test_report_js_logic.py` need `node`; they are skipped without it.

## Verifying the installation

1. `scripts/setup_linux.sh --with-tests` ends with `Test suite passed`.
2. `reconmatrix --version` prints `reconmatrix-recon 0.1.0`.
3. `reconmatrix doctor` shows the tools you expect as installed.
4. `which httpx` resolves to the Go binary (for example `~/go/bin/httpx`), and
   `httpx -version` prints `Current Version`.

## Common errors

| Symptom | Fix |
|---|---|
| `The virtual environment was not created successfully because ensurepip is not available` | `sudo apt install python3.12-venv` |
| `.venv/bin/python: No such file or directory` / bad interpreter | Venv copied from another machine. Run `mv .venv .venv.old`, then rerun setup. |
| `ModuleNotFoundError: No module named 'reconmatrix'` | Activate the venv (`source .venv/bin/activate`) or rerun `pip install -e .` |
| Plugins show **skipped** with `binary not found on $PATH` | Install that tool, or add `$(go env GOPATH)/bin` to `PATH` |
| httpx plugins fail with odd arguments | A different `httpx` (e.g. the Python CLI) is first on `PATH`. Fix the `PATH` order. |
| naabu build fails (`pcap.h: No such file`) | `sudo apt install libpcap-dev` |
| `report.pdf` not produced | Install the PDF extra: `pip install -e ".[pdf]"` |
| `Invalid value for target … IP address/CIDR range` | Scans are domain-rooted. Pass the domain instead. |
| Doctor: `PATH conflict: <tool>` | Two different executables share the name (e.g. pipx and apt copies of wafw00f). The first on PATH is used; remove or reorder the other. |
| Plugin run note `time budget reached: N of M hosts not scanned` | Large scope: raise `concurrency.fanout_budget_seconds` (or set `0`). |

## Known limitations

- **Multiple domains run as separate scans**, each with its own workspace/DB and report; they
  are not merged into one cross-domain report (the `scan_index.json` links them).
- The built-in recursive crawler (`recursive-crawl`) complements katana rather than replacing
  it. It fetches text assets only (HTML/JS/CSS/XML/JSON/specs); it does not execute
  JavaScript, so purely runtime-built URLs are still katana's domain.
- OpenAPI/Swagger documents are parsed for paths, methods, and parameters. GraphQL and
  WebSocket endpoints are **discovered and recorded as candidates**; no GraphQL introspection
  or schema download is performed (read-only discovery only).
- API endpoints from the URL classifier / JS without a spec still use an **inferred** method
  default; only spec-derived endpoints carry real methods.
- Correlation links assets by recorded evidence (DNS, host, source URL, finding target). It is
  not a full ownership graph and never infers links from a shared CDN/provider.
- The duration improvements are backed by worst-case analysis and offline mock benchmarks
  (`scripts/benchmark.py`, `tests/unit/test_fanout.py`, `tests/unit/test_benchmark.py`), not
  by re-timing a real large scan.
