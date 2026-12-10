"""Generates the ``next-stage/`` handoff directory (docs/ARCHITECTURE.md section 14).

Every file here is derived from the database — the single source of truth — so the whole
tree is deduplicated, normalized, and consistent with the report by construction. The files
are the tool-ready inputs for the manual/automated testing that follows recon (Burp,
SQLMap, Dalfox, Commix, ffuf, Nuclei, and LLM triage). ReconMatrix itself never runs any of
them: this is a recon-to-testing handoff, not exploitation.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable
from urllib.parse import urlsplit

from reconmatrix.application.services.injection_dedup import dedupe_by_injection_point
from reconmatrix.application.services.parameter_classifier import (
    ParamCategory,
    classify_parameters,
)
from reconmatrix.application.services.scope_matcher import ScopeMatcher
from reconmatrix.core.domain.finding import InterestingFinding
from reconmatrix.core.domain.host import Host
from reconmatrix.core.domain.javascript_endpoint import JavascriptEndpoint
from reconmatrix.core.domain.url import URL
from reconmatrix.core.enums import FindingType, URLCategory
from reconmatrix.infrastructure.persistence.repositories.bundle import RepositoryBundle
from reconmatrix.infrastructure.workspace.workspace import Workspace

# URL-classifier categories that constitute an API surface.
_API_URL_CATEGORIES = frozenset(
    {URLCategory.API, URLCategory.REST, URLCategory.GRAPHQL, URLCategory.SWAGGER}
)
# js-endpoint categories (see plugins/javascript/js_endpoints.py) that are API calls.
_API_JS_CATEGORIES = frozenset({"rest_api", "graphql", "swagger", "fetch_call", "axios_call"})
# URL categories that make a URL a login/auth entry point.
_LOGIN_CATEGORIES = frozenset(
    {URLCategory.LOGIN, URLCategory.AUTH, URLCategory.REGISTER, URLCategory.FORGOT_PASSWORD}
)
# URL categories that keep a host/URL "interesting" (worth manual attention).
_INTERESTING_URL_CATEGORIES = frozenset(
    {
        URLCategory.ADMIN,
        URLCategory.LOGIN,
        URLCategory.AUTH,
        URLCategory.INTERESTING,
        URLCategory.API,
        URLCategory.REST,
        URLCategory.GRAPHQL,
        URLCategory.SWAGGER,
        URLCategory.UPLOAD,
        URLCategory.PAYMENT,
    }
)

_AUTH_ENDPOINT_RE = re.compile(
    r"(?i)/(auth|login|logout|oauth|token|session|signin|sso|saml|oidc|jwt)\b"
)

# nuclei: probe-worthy response statuses, and the error walls it must never be pointed at.
_NUCLEI_STATUS = frozenset({200, 201, 202, 204, 301, 302, 307, 308, 401, 403})
_NUCLEI_EXCLUDE = frozenset({404, 429, 500, 502, 503, 504})


def _looks_like_endpoint(value: str) -> bool:
    """A JS-extracted endpoint we're willing to hand downstream: an absolute URL or a
    rooted path, not a bare token or fragment."""
    value = value.strip()
    return value.startswith(("http://", "https://", "/")) and len(value) > 1


class NextStageExporter:
    """Writes the ``next-stage/`` tree. All outputs are sorted, deduplicated, and validated
    (URLs come pre-normalized from the URL model; JS endpoints are shape-checked)."""

    def __init__(self, workspace: Workspace, repos: RepositoryBundle) -> None:
        self._workspace = workspace
        self._repos = repos
        # These files are fed straight into downstream testing tools, so every absolute URL
        # is re-checked against the authorized scope here — the last line of defence for
        # values that never passed the URL repository's filter (JS-extracted websocket /
        # GraphQL endpoints, findings, databases from older versions).
        scope = repos.scan.get_scope(repos.scan_id) if repos.scan_id else None
        self._matcher = ScopeMatcher(scope) if scope is not None else None
        self.dropped_out_of_scope = 0

    def export_all(self) -> None:
        self._workspace.next_stage_dir.mkdir(parents=True, exist_ok=True)

        urls = list(self._repos.urls.list_all())
        live_hosts = [h for h in self._repos.hosts.list_all() if h.is_live]
        findings = list(self._repos.findings.list_all())
        js_endpoints = list(self._repos.js_endpoints.list_all())

        by_category: dict[URLCategory, set[str]] = defaultdict(set)
        for url in urls:
            for category in url.categories:
                by_category[category].add(url.normalized_url)

        param_targets, parameterized = self._parameter_targets(urls)
        finding_urls = self._finding_urls(findings)

        self._write_category_urls(by_category, finding_urls, param_targets, parameterized)
        self._write_targets(param_targets)
        self._write_api(by_category, js_endpoints)
        self._write_protocols(by_category, js_endpoints)
        self._write_hosts(urls, live_hosts, findings, by_category, parameterized)
        self._write_nuclei(urls, live_hosts)
        self._write_ffuf(by_category, param_targets, live_hosts)

    # -- shared derivations ------------------------------------------------------------

    @staticmethod
    def _parameter_targets(urls: Iterable[URL]) -> tuple[dict[ParamCategory, set[str]], set[str]]:
        """Bucket every parameterized URL by the security category of its parameters, and
        collect the full set of parameterized URLs."""
        targets: dict[ParamCategory, set[str]] = {category: set() for category in ParamCategory}
        parameterized: set[str] = set()
        for url in urls:
            if not url.query_keys:
                continue
            parameterized.add(url.normalized_url)
            for category in classify_parameters(url.query_keys):
                targets[category].add(url.normalized_url)
        return targets, parameterized

    @staticmethod
    def _finding_urls(findings: Iterable[InterestingFinding]) -> dict[FindingType, set[str]]:
        urls_by_type: dict[FindingType, set[str]] = defaultdict(set)
        for finding in findings:
            if finding.url:
                urls_by_type[finding.finding_type].add(finding.url)
        return urls_by_type

    # -- file groups -------------------------------------------------------------------

    def _write_category_urls(
        self,
        by_category: dict[URLCategory, set[str]],
        finding_urls: dict[FindingType, set[str]],
        param_targets: dict[ParamCategory, set[str]],
        parameterized: set[str],
    ) -> None:
        admin = by_category[URLCategory.ADMIN] | finding_urls[FindingType.ADMIN_PANEL]
        login = set().union(*(by_category[c] for c in _LOGIN_CATEGORIES))
        login |= finding_urls[FindingType.LOGIN_PAGE] | finding_urls[FindingType.OAUTH_SSO]
        interesting = by_category[URLCategory.INTERESTING] | {
            u for urls in finding_urls.values() for u in urls
        }
        upload = by_category[URLCategory.UPLOAD] | param_targets[ParamCategory.UPLOAD]
        download = by_category[URLCategory.DOWNLOAD] | param_targets[ParamCategory.DOWNLOAD]

        self._write("admin_urls.txt", admin)
        self._write("login_urls.txt", login)
        self._write("interesting_urls.txt", interesting)
        self._write("parameter_urls.txt", parameterized)
        self._write("upload_urls.txt", upload)
        self._write("download_urls.txt", download)

    def _write_targets(self, param_targets: dict[ParamCategory, set[str]]) -> None:
        # Injection scanners (sqlmap, dalfox, commix, …) test the *parameter*, not its
        # value, so a crawl that found ?id=1, ?id=2 … ?id=9999 only needs one of them.
        # Collapsing value-variations to one representative per injection point keeps the
        # exact same coverage while cutting the scanner workload by orders of magnitude —
        # on a large recon this is the difference between dalfox/sqlmap finishing in
        # minutes and timing out after 20.
        dedupe = dedupe_by_injection_point
        self._write("sqlmap_targets.txt", dedupe(param_targets[ParamCategory.SQLI]))
        self._write("dalfox_targets.txt", dedupe(param_targets[ParamCategory.XSS]))
        self._write("commix_targets.txt", dedupe(param_targets[ParamCategory.COMMAND_INJECTION]))
        self._write("ssrf_targets.txt", dedupe(param_targets[ParamCategory.SSRF]))
        self._write("lfi_targets.txt", dedupe(param_targets[ParamCategory.LFI]))

    def _write_api(
        self,
        by_category: dict[URLCategory, set[str]],
        js_endpoints: list[JavascriptEndpoint],
    ) -> None:
        api = set().union(*(by_category[c] for c in _API_URL_CATEGORIES))
        api |= {
            e.endpoint
            for e in js_endpoints
            if e.category in _API_JS_CATEGORIES and _looks_like_endpoint(e.endpoint)
        }
        auth = {endpoint for endpoint in api if _AUTH_ENDPOINT_RE.search(endpoint)}
        auth |= by_category[URLCategory.AUTH] | by_category[URLCategory.LOGIN]
        self._write("api_endpoints.txt", api)
        self._write("auth_endpoints.txt", auth)

    def _write_protocols(
        self,
        by_category: dict[URLCategory, set[str]],
        js_endpoints: list[JavascriptEndpoint],
    ) -> None:
        graphql = by_category[URLCategory.GRAPHQL] | {
            e.endpoint
            for e in js_endpoints
            if e.category == "graphql" and _looks_like_endpoint(e.endpoint)
        }
        websocket = {e.endpoint for e in js_endpoints if e.category == "websocket" and e.endpoint}
        self._write("graphql.txt", graphql)
        self._write("websocket.txt", websocket)

    def _write_hosts(
        self,
        urls: list[URL],
        live_hosts: list[Host],
        findings: list[InterestingFinding],
        by_category: dict[URLCategory, set[str]],
        parameterized: set[str],
    ) -> None:
        self._write("live_hosts.txt", {h.url for h in live_hosts})

        interesting_hostnames: set[str] = set()
        for category in _INTERESTING_URL_CATEGORIES:
            interesting_hostnames |= {_hostname(u) for u in by_category[category]}
        interesting_hostnames |= {_hostname(u) for u in parameterized}
        interesting_hostnames |= {_hostname(f.url) for f in findings if f.url}
        interesting_hostnames.discard("")

        interesting_hosts = {h.url for h in live_hosts if _hostname(h.url) in interesting_hostnames}
        self._write("interesting_hosts.txt", interesting_hosts)

    def _write_nuclei(self, urls: list[URL], live_hosts: list[Host]) -> None:
        targets = {h.url for h in live_hosts}
        for url in urls:
            if url.status_code in _NUCLEI_EXCLUDE:
                continue
            if url.status_code in _NUCLEI_STATUS or url.categories & _INTERESTING_URL_CATEGORIES:
                targets.add(url.normalized_url)
        self._write("nuclei_targets.txt", targets)

    def _write_ffuf(
        self,
        by_category: dict[URLCategory, set[str]],
        param_targets: dict[ParamCategory, set[str]],
        live_hosts: list[Host],
    ) -> None:
        host_roots = {_host_root(h.url) for h in live_hosts}
        host_roots.discard("")

        upload_urls = by_category[URLCategory.UPLOAD] | param_targets[ParamCategory.UPLOAD]
        admin_dirs = {_dir_of(u) for u in by_category[URLCategory.ADMIN]}
        upload_dirs = {_dir_of(u) for u in upload_urls}
        backup_dirs = host_roots | {_dir_of(u) for u in by_category[URLCategory.INTERESTING]}

        self._write("ffuf_admin.txt", _fuzz(admin_dirs or host_roots))
        self._write("ffuf_upload.txt", _fuzz(upload_dirs or host_roots))
        self._write("ffuf_backup.txt", _fuzz(backup_dirs))

    # -- io ----------------------------------------------------------------------------

    def _in_scope(self, value: str) -> bool:
        if self._matcher is None or "://" not in value:
            return True  # no recorded scope, or a relative reference (no host to check)
        host = urlsplit(value).hostname
        return host is not None and self._matcher.is_in_scope(host)

    def _write(self, filename: str, values: Iterable[str]) -> None:
        candidates = {v for v in values if v}
        lines = sorted(v for v in candidates if self._in_scope(v))
        self.dropped_out_of_scope += len(candidates) - len(lines)
        content = "\n".join(lines)
        self._workspace.next_stage_path(filename).write_text(content + "\n" if lines else "")


def _hostname(url: str | None) -> str:
    if not url:
        return ""
    return urlsplit(url).hostname or ""


def _host_root(url: str) -> str:
    parts = urlsplit(url)
    if not parts.scheme or not parts.netloc:
        return ""
    return f"{parts.scheme}://{parts.netloc}/"


def _dir_of(url: str) -> str:
    """The directory a URL lives in, with a trailing slash — the base for ffuf fuzzing."""
    parts = urlsplit(url)
    if not parts.scheme or not parts.netloc:
        return ""
    path = parts.path or "/"
    if not path.endswith("/"):
        path = path.rsplit("/", 1)[0] + "/"
    return f"{parts.scheme}://{parts.netloc}{path}"


def _fuzz(bases: Iterable[str]) -> set[str]:
    """Append ffuf's ``FUZZ`` keyword to each base directory URL."""
    return {f"{base}FUZZ" for base in bases if base}
