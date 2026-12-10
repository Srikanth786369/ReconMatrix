"""Interesting-asset detection — recon artifacts a bug bounty hunter wants surfaced
immediately (admin panels, devops tools, database consoles, cloud storage buckets,
docker/k8s exposure, phpinfo, status pages, exposed .git/.env/backups), never a
vulnerability verdict.

False-positive philosophy: every rule here emits a *candidate*; the report layer
(``reporting/aggregations.partition_findings``) is the single probe-evidence gate that
decides whether a candidate becomes a confirmed Interesting Finding. So the rules below
keep two invariants:

* Anchor patterns tightly so we don't generate obviously wrong candidates in the first
  place. ``_BACKUP_RE`` and ``_CONFIG_RE`` require a real extension at the end of the
  path, not a substring anywhere in the URL (``/app.yaml-storage/`` is not a config
  exposure). ``_ENV_RE`` only matches a bare ``/.env`` or ``/.env.<suffix>`` basename,
  never ``/environment/`` or ``/preview/env/``.
* Negative filters knock out the common look-alikes that triaged as noise in 35+ real
  scans — doc/SPA paths like ``/api-docs``, ``/api-reference`` and framework static
  bundles like ``/_next/static/``.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from reconmatrix.application.services.classifier import classify_url
from reconmatrix.core.domain.finding import InterestingFinding
from reconmatrix.core.domain.url import URL
from reconmatrix.core.enums import FindingType, URLCategory

_DEVOPS_TOOL_RE = re.compile(
    r"(?<![A-Za-z0-9])(jenkins|grafana|kibana|prometheus|sonarqube|gitlab|jira|confluence)(?![A-Za-z0-9])",
    re.I,
)
_DATABASE_CONSOLE_RE = re.compile(
    r"(?<![A-Za-z0-9])(phpmyadmin|adminer|pgadmin)(?![A-Za-z0-9])", re.I
)
_CLOUD_STORAGE_RE = re.compile(
    r"(s3[.-][a-z0-9-]*\.amazonaws\.com|s3\.amazonaws\.com|storage\.googleapis\.com|"
    r"blob\.core\.windows\.net)",
    re.I,
)
_DOCKER_K8S_RE = re.compile(
    r"(/docker-compose\.ya?ml$|/dockerfile$|/v2/_catalog$|/api/v1/namespaces(/|$)|/\.kube/config$)",
    re.I,
)
_PHPINFO_RE = re.compile(r"/(phpinfo\.php|info\.php)$", re.I)
_STATUS_PAGE_RE = re.compile(
    r"/(status|health|healthz|readiness|liveness|actuator(/health)?|server-status|server-info)/?$",
    re.I,
)
# ``.git`` exposure: either the directory itself (``/.git`` or ``/.git/``) or one of its
# internal files. Bare substring ``.git`` elsewhere in the URL (``/digital-gifts/``,
# ``git-sdk-0.14.0.min.js``) must not match.
_GIT_RE = re.compile(r"(^|/)\.git(/|$)", re.I)
# ``.env`` exposure: bare basename only — ``/.env`` or ``/.env.<suffix>``. Never match a
# path segment like ``/environment/`` or query strings containing ``env=prod``.
_ENV_RE = re.compile(r"(^|/)\.env(\.[a-z0-9_-]{1,20})?$", re.I)
# Backups/dumps. Two tiers, because a bare archive extension is a poor signal on its own:
# public sites serve huge numbers of legitimate ``.zip``/``.tar.gz`` downloads (press kits,
# software drivers, SDKs), none of which are backups.
#
# Tier 1 — backup/dump-specific extensions (``.bak``, ``.sql``, ``.dump``, …): these are
# almost never a deliberate download, so an extension at the path tail is enough.
_BACKUP_EXT_RE = re.compile(
    r"/[^/]{1,}\.(bak|backup|old|orig|save|swp|sql|sqlite3?|db|dump)$", re.I
)
# Tier 2 — generic archives (``.zip``, ``.tar``, ``.gz``, …): flagged only when the file
# name itself carries a backup/dump hint, so ``db-backup.zip`` or ``site.sql.gz`` match but
# ``dl-press-image-ceo.zip`` / ``driver_linux_amd64.tar.gz`` do not.
_ARCHIVE_EXT_RE = re.compile(r"/([^/]{1,})\.(zip|tar|gz|tgz|tbz2?|bz2|rar|7z)$", re.I)
_ARCHIVE_BACKUP_HINT_RE = re.compile(
    r"(?:^|[_.\-])(?:backup|bak|dump|dmp|old|orig|snapshot)(?:[_.\-]|$)"
    r"|\.(?:sql|sqlite3?|db|mdb|bak)(?:$|[_.\-])"
    r"|(?:mysqldump|pg_?dump|wwwroot|htdocs|database|full[_.\-]?backup|site[_.\-]?archive)",
    re.I,
)
# Config files: same anchoring as backups. Skip hits whose basename is a known benign
# SPA/manifest filename (handled by the negative filter below).
_CONFIG_RE = re.compile(
    r"/[^/]{1,}\.(ini|conf|cfg|config|ya?ml|properties|toml)$", re.I
)
_OAUTH_SSO_RE = re.compile(r"(?<![A-Za-z0-9])(oauth|sso|saml)(?![A-Za-z0-9])", re.I)

# Paths that look like one of the patterns above but are known-benign in modern SPAs and
# OpenAPI-documented products. Anything whose path starts with (or equals) one of these
# is dropped before we even check the probe gate.
_BENIGN_PATH_PREFIXES: tuple[str, ...] = (
    "/api-docs",
    "/api-reference",
    "/api/docs",
    "/apidocs",
    "/apidoc",
    "/openapi",
    "/_next/static/",
    "/_nuxt/",
    "/__nextjs_",
    "/_vercel/",
    "/static/",
    "/assets/",
    "/vendor/",
    "/public/",
)
# Filenames that match _CONFIG_RE but are published-by-design (SPA/PWA manifests, bundler
# config, well-known public configs). Matched case-insensitively against the URL basename.
_BENIGN_CONFIG_BASENAMES: frozenset[str] = frozenset(
    name.lower()
    for name in (
        "manifest.yaml",
        "manifest.yml",
        "swagger.yaml",
        "swagger.yml",
        "openapi.yaml",
        "openapi.yml",
        "robots.yaml",
        "sitemap.yml",
        # Common framework/public files
        "tsconfig.json",
    )
)


def _is_benign_path(path: str) -> bool:
    low = path.lower()
    return any(low == p.rstrip("/") or low.startswith(p) for p in _BENIGN_PATH_PREFIXES)


# Editorial / marketing / search path segments. When a tool keyword (jenkins, grafana,
# phpmyadmin, …) or an admin/login word appears *inside* one of these sections it is the
# page's topic, not an exposed instance: ``/technologies/grafana`` is a page about Grafana,
# ``/email-finder/adobe.com/april+jenkins`` is a search result whose keyword is a person's
# surname. Matched segment-by-segment so locale prefixes (``/fr/technologies/…``) still hit.
_CONTENT_SEGMENTS: frozenset[str] = frozenset(
    {
        "technologies", "technology", "blog", "blogs", "resources", "resource",
        "docs", "doc", "documentation", "guide", "guides", "learn", "learning",
        "article", "articles", "news", "help", "support", "glossary", "wiki",
        "kb", "faq", "faqs", "search", "try", "comparison", "compare", "comparisons",
        "alternative", "alternatives", "integration", "integrations", "tutorial",
        "tutorials", "academy", "ebook", "ebooks", "webinar", "webinars",
        "case-study", "case-studies", "template", "templates", "pricing", "feature",
        "features", "product", "products", "solution", "solutions", "use-case",
        "use-cases", "directory", "email-finder", "examples", "example", "about",
    }
)
# Source / build artifacts harvested from bundles, sourcemaps and crawlers, plus static
# media/document assets. A component file like ``/pages/Dashboard/Index.tsx`` is source, not
# a served admin panel; a file like ``/hubfs/Jira_feature.png`` is an image that merely
# carries a tool's name, not a live Jira instance (this was the single largest false
# positive — a tool keyword inside a static-asset filename).
_SOURCE_ASSET_EXT: tuple[str, ...] = (
    ".js", ".tsx", ".jsx", ".ts", ".vue", ".svelte", ".mjs", ".cjs",
    ".map", ".scss", ".sass", ".less", ".css",
    # images / media / fonts / documents
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".bmp", ".avif",
    ".mp4", ".mp3", ".webm", ".avi", ".mov", ".woff", ".woff2", ".ttf", ".eot",
    ".pdf", ".doc", ".docx", ".ppt", ".pptx", ".xls", ".xlsx",
)
# OAuth/OIDC/SAML *flow* endpoints. A keyword like ``admin`` in an authorization URL (e.g.
# a Keycloak ``/realms/admin/protocol/openid-connect/auth`` realm) is part of the login
# redirect, not an exposed admin panel, so weak keyword findings are suppressed on them.
_OAUTH_FLOW_RE = re.compile(
    r"/(?:protocol/openid-connect/|oauth2?/|connect/(?:authorize|token)|"
    r"as/authorization\.oauth2|saml2?/|adfs/|\.well-known/openid)",
    re.I,
)


# Asset / CDN host labels. A tool keyword on ``logos.target.com/gitlab.com`` is the name
# of a served asset (a company logo looked up by domain), not an exposed tool instance.
_ASSET_HOST_LABELS: frozenset[str] = frozenset(
    {"logos", "logo", "cdn", "assets", "static", "img", "images", "media", "fonts"}
)
# Documentation / knowledge-base host labels. A keyword like ``sso`` or ``jira`` in a page
# served from ``docs.target.com`` is the subject of a manual (``.../sso/sso-ad.html``), not
# a live SSO endpoint or tool instance — the same reasoning as ``_CONTENT_SEGMENTS`` but for
# a dedicated docs *subdomain*. Kept conservative so app-hosting labels aren't swept in.
_DOC_HOST_LABELS: frozenset[str] = frozenset(
    {"docs", "doc", "documentation", "help", "support", "kb", "wiki", "manual",
     "faq", "guide", "guides", "learn", "academy", "knowledgebase"}
)
# Object-storage endpoints (S3, OTC OBS, GCS, Azure Blob, …). A keyword like ``admin`` in a
# path served from a bucket is a stored static file (e.g. Django-admin JS shipped to a CDN
# bucket), never a live, exploitable instance — the bucket itself is still reported by the
# separate cloud-storage rule. Matched anywhere in the host, so a bucket-named subdomain
# (``vil-vcs-production-public.obs.eu-de.otc.t-systems.com``) is caught.
_OBJECT_STORAGE_HOST_RE = re.compile(
    r"\.obs\.[a-z0-9-]+\."  # OTC / Huawei OBS:  <bucket>.obs.<region>.<provider>
    r"|\.s3[.-]"  # AWS S3:  <bucket>.s3.<region>.amazonaws.com / s3-<region>
    r"|\.oss-[a-z0-9-]+\.aliyuncs\.com"  # Alibaba OSS
    r"|\.blob\.core\.windows\.net"  # Azure Blob
    r"|storage\.googleapis\.com"  # Google Cloud Storage
    r"|\.r2\.cloudflarestorage\.com"  # Cloudflare R2
    r"|\.digitaloceanspaces\.com",  # DigitalOcean Spaces
    re.I,
)


def _is_content_context(path: str) -> bool:
    return any(seg.lower() in _CONTENT_SEGMENTS for seg in path.split("/") if seg)


def _is_asset_host(host: str) -> bool:
    host = (host or "").lower()
    return host.split(".", 1)[0] in _ASSET_HOST_LABELS or bool(
        _OBJECT_STORAGE_HOST_RE.search(host)
    )


def _is_doc_host(host: str) -> bool:
    """True when the host's leading label marks it a documentation / KB subdomain, where a
    tool or auth keyword is the topic of a page rather than a live instance."""
    return (host or "").lower().split(".", 1)[0] in _DOC_HOST_LABELS


def _is_source_or_asset(path: str) -> bool:
    return path.lower().rsplit("?", 1)[0].endswith(_SOURCE_ASSET_EXT)


def _basename(path: str) -> str:
    return path.rsplit("/", 1)[-1]


def detect_url_findings(
    url: URL, source_plugin: str = "interesting-detector"
) -> Iterator[InterestingFinding]:
    """Yield every interesting-asset finding this URL matches. A single URL may match
    more than one rule (e.g. a backup of a config file matches both).

    Rules are evaluated against ``url.path`` (never the query string, which is a frequent
    source of substring false positives) except for the host-based cloud-storage rule.
    """
    path = url.path or "/"
    haystack = f"{url.host}{path}"

    # Benign-path short-circuit: documentation, SPA static bundles, framework internals.
    # We still categorise these via classify_url (so they appear in the URL inventory),
    # but we never raise an Interesting Finding for them.
    if _is_benign_path(path):
        return

    def _finding(finding_type: FindingType, note: str | None = None) -> InterestingFinding:
        return InterestingFinding(
            finding_type=finding_type,
            url=url.normalized_url,
            evidence=url.normalized_url,
            note=note,
            source_plugin=source_plugin,
        )

    if _GIT_RE.search(path):
        yield _finding(FindingType.GIT_EXPOSURE)
    if _ENV_RE.search(path):
        yield _finding(FindingType.ENV_EXPOSURE)
    if _BACKUP_EXT_RE.search(path):
        yield _finding(FindingType.BACKUP_FILE)
    elif (archive := _ARCHIVE_EXT_RE.search(path)) and _ARCHIVE_BACKUP_HINT_RE.search(
        archive.group(1)
    ):
        # A generic archive only counts when its name looks like a backup/dump.
        yield _finding(FindingType.BACKUP_FILE)
    elif _CONFIG_RE.search(path) and _basename(path).lower() not in _BENIGN_CONFIG_BASENAMES:
        # Published-by-design manifest/config filenames are inventory, not findings.
        yield _finding(FindingType.CONFIG_EXPOSURE)

    # Weak keyword / classification rules (a tool name or an admin/login word matched by
    # position) are suppressed on editorial pages and source artifacts, where the keyword
    # is the topic rather than a live, exposed instance. The tightly anchored file-exposure
    # rules below (.git/.env/backup/phpinfo/docker/status) are not gated — they require a
    # real filename or path tail and don't misfire on content pages.
    weak_signal = not (
        _is_content_context(path)
        or _is_source_or_asset(path)
        or _is_asset_host(url.host)
        or _is_doc_host(url.host)
        or _OAUTH_FLOW_RE.search(path)
    )

    if weak_signal and (match := _DEVOPS_TOOL_RE.search(haystack)):
        yield _finding(FindingType.DEVOPS_TOOL, note=match.group(1).lower())
    if weak_signal and _DATABASE_CONSOLE_RE.search(haystack):
        yield _finding(FindingType.DATABASE_CONSOLE)
    if _CLOUD_STORAGE_RE.search(haystack):
        yield _finding(FindingType.CLOUD_STORAGE_BUCKET)
    if _DOCKER_K8S_RE.search(path):
        yield _finding(FindingType.DOCKER_KUBERNETES)
    if _PHPINFO_RE.search(path):
        yield _finding(FindingType.PHPINFO_EXPOSURE)
    if _STATUS_PAGE_RE.search(path):
        yield _finding(FindingType.STATUS_PAGE)

    categories = classify_url(url)
    if weak_signal and URLCategory.ADMIN in categories:
        yield _finding(FindingType.ADMIN_PANEL)
    if weak_signal and URLCategory.LOGIN in categories:
        yield _finding(FindingType.LOGIN_PAGE)
    if weak_signal and (URLCategory.SWAGGER in categories or URLCategory.GRAPHQL in categories):
        yield _finding(FindingType.API_DOCS)
    if URLCategory.WEBHOOK in categories:
        yield _finding(FindingType.WEBHOOK_ENDPOINT)
    if weak_signal and URLCategory.AUTH in categories and _OAUTH_SSO_RE.search(path):
        yield _finding(FindingType.OAUTH_SSO)
