"""Derived analytics for the report dashboard.

Pure functions that turn the flat, deduplicated records the repositories return into the
aggregates, histograms, and cross-record intelligence the dashboard renders: top-N
rollups, technology merge/confidence, header-based technology inference, security-header
posture, email-security (SPF/DMARC/DKIM/MX/CAA) posture, cloud-asset grouping, and
subdomain-takeover fingerprints.

Everything here is *reporting-only* attack-surface intelligence — fingerprint presence,
never a vulnerability verdict or an exploitation step. Inputs are plain JSON-safe dicts
(the ``model_dump(mode="json")`` of domain models) so these functions stay decoupled from
the persistence layer and are trivially unit-testable.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from typing import Any
from urllib.parse import urljoin, urlsplit

from reconmatrix.application.services.attribution import is_attributable
from reconmatrix.application.services.js_fingerprint import fingerprint_js_library
from reconmatrix.application.services.osint_extract import correlate_people
from reconmatrix.application.services.risk_model import (
    SEVERITY_ORDER,
    TAKEOVER_SEVERITY,
    finding_severity,
    severity_for_secret,
    severity_rank,
    severity_weight,
)
from reconmatrix.application.services.url_validation import (
    CONFIRMED,
    finding_verdict,
    keep_in_inventory,
    liveness_label,
)
from reconmatrix.core.enums import Severity

# --------------------------------------------------------------------------------------
# Generic rollups
# --------------------------------------------------------------------------------------


def top_counts(
    items: Iterable[Mapping[str, Any]],
    key: str,
    limit: int = 10,
    *,
    skip_empty: bool = True,
) -> list[dict[str, Any]]:
    """Return the ``limit`` most common values of ``key`` as ``{label, count}`` dicts."""
    counter: Counter[str] = Counter()
    for item in items:
        value = item.get(key)
        if value is None or (skip_empty and value == ""):
            continue
        counter[str(value)] += 1
    return [{"label": label, "count": count} for label, count in counter.most_common(limit)]


def status_bucket(status_code: int | None) -> str:
    if status_code is None:
        return "none"
    return f"{status_code // 100}xx"


def status_histogram(items: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Group records by HTTP status class (2xx/3xx/4xx/5xx) for the dashboard chart."""
    counter: Counter[str] = Counter()
    for item in items:
        code = item.get("status_code")
        if code is None:
            continue
        counter[status_bucket(int(code))] += 1
    order = ["1xx", "2xx", "3xx", "4xx", "5xx"]
    return [
        {"label": bucket, "count": counter[bucket]} for bucket in order if counter.get(bucket)
    ]


def _build_probe_index(
    urls: Sequence[Mapping[str, Any]],
) -> dict[str, tuple[int | None, str | None]]:
    """Map every collected URL (by normalized *and* raw form) to its probed
    ``(status_code, content_type)`` — the metadata the validation engine needs, read back
    from the DB so nothing is re-fetched (item 14)."""
    index: dict[str, tuple[int | None, str | None]] = {}
    for url in urls:
        meta = (url.get("status_code"), url.get("content_type"))
        for key in (url.get("normalized_url"), url.get("raw_url")):
            if key:
                index[str(key)] = meta
    return index


# Public name for the probe index so the dashboard can build it once per report and share it
# across the consumers below instead of each rebuilding it over every URL.
ProbeIndex = dict[str, tuple[int | None, str | None]]
build_probe_index = _build_probe_index


# Sources that already validated a finding's content by actively probing + inspecting the
# response body (so the report-time re-check would be redundant / could wrongly drop them).
# ``cloud-buckets`` only ever emits a finding for a *confirmed public* bucket (it inspects
# the ``ListBucketResult``/``EnumerationResults`` body), so its findings are pre-validated;
# the regex ``interesting-finding-detector`` path is not, and is re-checked below.
_VALIDATED_FINDING_SOURCES = frozenset({"sensitive-files", "cloud-buckets"})


def partition_findings(
    findings: Sequence[Mapping[str, Any]],
    urls: Sequence[Mapping[str, Any]],
    *,
    validated_sources: frozenset[str] = _VALIDATED_FINDING_SOURCES,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Split findings into ``(confirmed, candidates)`` — the central false-positive defence.

    Pipeline: candidate → probe evidence → verdict. A filename, keyword, or URL pattern alone
    never confirms anything (see :func:`url_validation.finding_verdict`):

    * Findings from ``validated_sources`` (``sensitive-files`` inspects the body, and
      ``cloud-buckets`` requires a listing body) are confirmed by their producer.
    * A finding with no URL (e.g. a secret-derived config exposure) rests on its own
      evidence and is kept.
    * Every other finding is checked against the probe metadata already in the DB (never
      re-fetched), falling back to the status the producing plugin recorded. ``401``/``403``,
      redirects, soft 404s, dead and never-probed URLs stay **candidates**.

    Every returned row carries ``validation`` (``confirmed``/``candidate``) and
    ``validation_reason``. Only confirmed rows may reach Interesting Findings or the risk
    score; candidates are reported separately as unvalidated inventory.
    """
    probe = _build_probe_index(urls)
    confirmed: list[dict[str, Any]] = []
    candidates: list[dict[str, Any]] = []
    for finding in findings:
        row = dict(finding)
        ftype = str(row.get("finding_type") or "")
        url = row.get("url")
        source = str(row.get("source_plugin") or "")
        if source in validated_sources:
            verdict, reason = CONFIRMED, f"content validated by {source}"
        elif not url:
            verdict, reason = CONFIRMED, "evidence-backed (no URL to probe)"
        else:
            status, ctype = probe.get(str(url), (None, None))
            if status is None and row.get("status_code") is not None:
                status = int(row["status_code"])
            verdict, reason = finding_verdict(ftype, status, ctype)
            if row.get("status_code") is None:
                row["status_code"] = status
        row["validation"] = verdict
        row["validation_reason"] = reason
        (confirmed if verdict == CONFIRMED else candidates).append(row)
    return confirmed, candidates


def filter_false_positive_findings(
    findings: Sequence[Mapping[str, Any]],
    urls: Sequence[Mapping[str, Any]],
    *,
    validated_sources: frozenset[str] = _VALIDATED_FINDING_SOURCES,
) -> list[dict[str, Any]]:
    """The confirmed half of :func:`partition_findings` (kept for existing callers)."""
    return partition_findings(findings, urls, validated_sources=validated_sources)[0]


def enrich_urls_with_host_metadata(
    urls: Sequence[Mapping[str, Any]],
    hosts: Sequence[Mapping[str, Any]],
    technologies: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Join each collected URL to its probed host (by scheme+hostname) and copy across the
    host-level metadata already gathered — liveness, HTTP ``Server`` header, page title,
    and detected technologies — so the report's URL rows carry that context without
    re-probing every URL. URLs whose host was never probed are passed through unchanged.
    """
    host_by_key: dict[tuple[str, str], Mapping[str, Any]] = {}
    for host in hosts:
        parts = urlsplit(str(host.get("url") or ""))
        if parts.hostname:
            host_by_key[(parts.scheme, parts.hostname)] = host

    tech_by_host: dict[str, set[str]] = {}
    for tech in technologies:
        host_url = tech.get("host_url")
        name = tech.get("name")
        if host_url and name:
            tech_by_host.setdefault(str(host_url), set()).add(str(name))

    enriched: list[dict[str, Any]] = []
    for url in urls:
        row = dict(url)
        matched = host_by_key.get((str(url.get("scheme")), str(url.get("host"))))
        # Only fall back to host-level metadata for URLs the probe didn't reach (is_alive
        # still None); a probed URL keeps its own per-URL values.
        if matched is not None and row.get("is_alive") is None:
            headers = matched.get("headers") or {}
            server = next(
                (str(v) for k, v in headers.items() if str(k).lower() == "server"), None
            )
            row["is_alive"] = matched.get("is_live")
            row["server"] = server
            row["host_title"] = matched.get("title")
            row["host_status_code"] = matched.get("status_code")
            row["technologies"] = sorted(tech_by_host.get(str(matched.get("url")), set()))
        enriched.append(row)
    return enriched


_RESPONSE_TIME_BUCKETS: tuple[tuple[float, str], ...] = (
    (100, "<100ms"),
    (500, "100-500ms"),
    (1000, "500ms-1s"),
    (3000, "1-3s"),
)
_RESPONSE_TIME_ORDER = ["<100ms", "100-500ms", "500ms-1s", "1-3s", ">3s"]


def response_time_distribution(urls: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Bucket probed URLs by response time for the dashboard's latency chart."""
    counter: Counter[str] = Counter()
    for url in urls:
        rt = url.get("response_time_ms")
        if rt is None:
            continue
        label = ">3s"
        for threshold, bucket in _RESPONSE_TIME_BUCKETS:
            if float(rt) < threshold:
                label = bucket
                break
        counter[label] += 1
    return [
        {"label": bucket, "count": counter[bucket]}
        for bucket in _RESPONSE_TIME_ORDER
        if counter.get(bucket)
    ]


def top_servers(urls: Iterable[Mapping[str, Any]], limit: int = 10) -> list[dict[str, Any]]:
    """Most common ``Server`` header values across probed URLs."""
    return top_counts(urls, "server", limit=limit)


def cms_summary(cms_detections: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Roll up CMS detections: per-platform host counts (for the chart) and the count of
    hosts running WordPress (whose opt-in enumeration details the dashboard surfaces)."""
    by_cms: Counter[str] = Counter()
    versions: dict[str, set[str]] = {}
    wordpress_hosts = 0
    for detection in cms_detections:
        name = str(detection.get("cms_name") or "")
        if not name:
            continue
        by_cms[name] += 1
        version = detection.get("version")
        if version:
            versions.setdefault(name, set()).add(str(version))
        if name == "WordPress":
            wordpress_hosts += 1
    breakdown = [
        {"label": name, "count": count, "versions": sorted(versions.get(name, set()))}
        for name, count in by_cms.most_common()
    ]
    return {
        "breakdown": breakdown,
        "wordpress_hosts": wordpress_hosts,
        "total": len(cms_detections),
    }


def redirect_stats(urls: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    """Redirect breakdown over probed URLs (those with a status code)."""
    probed = 0
    redirected = 0
    for url in urls:
        if url.get("status_code") is None:
            continue
        probed += 1
        if url.get("redirect_location"):
            redirected += 1
    return {
        "total_probed": probed,
        "redirected": redirected,
        "not_redirected": max(0, probed - redirected),
    }


def _band(value: int, bands: Sequence[tuple[int, int]]) -> int:
    """Return the points for the highest threshold ``value`` reaches (bands ascending)."""
    points = 0
    for threshold, band_points in bands:
        if value >= threshold:
            points = band_points
    return points


def attack_surface_score(
    *,
    live_hosts: int,
    open_ports: int,
    urls: int,
    findings: int,
    secrets: int,
    takeover: int,
) -> dict[str, Any]:
    """A 0-100 indicator of how large/exposed the discovered attack surface is (bigger =
    more to review). Recon signal only — it measures surface size, not vulnerability."""
    scored = [
        ("Live hosts", live_hosts, _band(live_hosts, [(1, 5), (5, 10), (20, 18), (50, 25)])),
        ("Open ports", open_ports, _band(open_ports, [(1, 3), (10, 8), (50, 15)])),
        ("URLs", urls, _band(urls, [(1, 3), (100, 8), (1000, 15), (10000, 20)])),
        ("Interesting findings", findings, _band(findings, [(1, 5), (10, 12), (50, 20)])),
        ("Secrets/exposures", secrets, _band(secrets, [(1, 10), (5, 20)])),
        ("Takeover candidates", takeover, _band(takeover, [(1, 10), (3, 20)])),
    ]
    factors = [{"name": name, "value": value, "points": points} for name, value, points in scored]
    score = min(100, sum(points for _, _, points in scored))
    if score < 25:
        label = "Minimal"
    elif score < 50:
        label = "Moderate"
    elif score < 75:
        label = "Large"
    else:
        label = "Extensive"
    return {"score": score, "label": label, "factors": factors}


def recon_score(dimensions: Mapping[str, int]) -> dict[str, Any]:
    """A 0-100 completeness score: how many recon dimensions produced data. Higher means
    broader coverage across the pipeline (subdomains, DNS, hosts, ports, tech, URLs, ...)."""
    present = {name: (count > 0) for name, count in dimensions.items()}
    covered = sum(1 for ok in present.values() if ok)
    total = len(present) or 1
    score = round(100 * covered / total)
    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 50:
        grade = "C"
    elif score >= 25:
        grade = "D"
    else:
        grade = "F"
    return {
        "score": score,
        "grade": grade,
        "covered": covered,
        "total": total,
        "dimensions": [{"name": name, "present": ok} for name, ok in present.items()],
    }


_SECRET_FINDING_TYPES = frozenset(
    {"git_exposure", "env_exposure", "backup_file", "config_exposure", "interesting_extension"}
)


def secrets_summary(
    findings: Sequence[Mapping[str, Any]],
    secrets: Sequence[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """Roll up detected secrets (from the dedicated ``secret`` table — masked credential
    strings with type/severity) plus secret/exposure-shaped findings (exposed .git/.env/
    backups/config) for the report's Secrets section.

    Backward-compatible: ``secrets`` is optional; called with findings only it behaves as
    before. Secret-table rows are richer (masked value + severity), so they lead the
    samples list.
    """
    relevant = [f for f in findings if str(f.get("finding_type")) in _SECRET_FINDING_TYPES]
    secret_rows = list(secrets)

    samples: list[dict[str, Any]] = [
        {
            "type": s.get("secret_type"),
            "evidence": s.get("masked_value"),
            "note": f"{s.get('severity')} · {s.get('source')}",
            "severity": s.get("severity"),
            # Fields the secret viewer needs (item 7): masked value, where it was found,
            # the line, and a redacted surrounding-code excerpt to render like a code viewer.
            "masked": s.get("masked_value"),
            "source": s.get("source"),
            "line": s.get("line_number"),
            "snippet": s.get("snippet"),
            "confidence": s.get("confidence"),
        }
        for s in secret_rows[:50]
    ]
    for f in relevant[: max(0, 50 - len(samples))]:
        samples.append(
            {
                "type": f.get("finding_type"),
                "evidence": f.get("evidence"),
                "note": f.get("note"),
                "severity": finding_severity(f).value,
            }
        )

    by_type: Counter[str] = Counter()
    for s in secret_rows:
        by_type[str(s.get("secret_type"))] += 1
    for f in relevant:
        by_type[str(f.get("finding_type"))] += 1
    by_type_rows = [
        {"label": label, "count": count} for label, count in by_type.most_common(20)
    ]

    critical = sum(1 for s in secret_rows if str(s.get("severity")) in ("critical", "high"))
    return {
        "total": len(relevant) + len(secret_rows),
        "by_type": by_type_rows,
        "samples": samples,
        "secret_count": len(secret_rows),
        "critical": critical,
    }


def service_distribution(services: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Top detected service names across open ports (for the Services chart)."""
    return top_counts(services, "service_name", limit=12)


def cookie_summary(hosts: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Cookie posture across live hosts: how many set cookies and how many use Secure /
    HttpOnly / SameSite, plus the most common cookie names."""
    names: Counter[str] = Counter()
    hosts_with_cookies = secure = http_only = same_site = 0
    for host in hosts:
        headers = host.get("headers") or {}
        if not isinstance(headers, Mapping):
            continue
        set_cookie = next(
            (str(v) for k, v in headers.items() if str(k).lower() == "set-cookie"), ""
        )
        if not set_cookie:
            continue
        hosts_with_cookies += 1
        low = set_cookie.lower()
        secure += "secure" in low
        http_only += "httponly" in low
        same_site += "samesite" in low
        for name in re.findall(r"(?:^|,\s*)([A-Za-z0-9_.\-]+)=", set_cookie):
            names[name] += 1
    return {
        "hosts_with_cookies": hosts_with_cookies,
        "secure": secure,
        "http_only": http_only,
        "same_site": same_site,
        "top_names": [{"label": n, "count": c} for n, c in names.most_common(10)],
    }


_JS_SECRET_CATEGORIES = frozenset({"stripe_key", "jwt", "aws_url", "firebase"})


def javascript_statistics(
    javascript_files: Sequence[Any], javascript_endpoints: Sequence[Mapping[str, Any]]
) -> dict[str, Any]:
    """JS discovery rollup: file/endpoint counts, endpoints by category, and how many
    credential-shaped endpoints were extracted from JS bodies."""
    secrets = sum(
        1 for e in javascript_endpoints if str(e.get("category")) in _JS_SECRET_CATEGORIES
    )
    return {
        "files": len(javascript_files),
        "endpoints": len(javascript_endpoints),
        "by_category": top_counts(javascript_endpoints, "category", limit=15),
        "secrets": secrets,
    }


_JS_IMPORT_CATEGORIES = frozenset({"import"})
_JS_EXPORT_CATEGORIES = frozenset({"export"})
_JS_REFERENCE_CATEGORIES = frozenset({"referenced_file", "source_map"})


def _js_filename(url: str) -> str:
    """Basename of a JS URL's path (``app.min.js`` from ``https://x/static/app.min.js``)."""
    path = urlsplit(url).path
    return path.rsplit("/", 1)[-1] or url


def javascript_file_inventory(
    urls: Sequence[Mapping[str, Any]],
    javascript_endpoints: Sequence[Mapping[str, Any]],
    *,
    probe_index: ProbeIndex | None = None,
) -> list[dict[str, Any]]:
    """Build the per-file JavaScript inventory the report drills into.

    Joins each discovered ``.js``/``.mjs`` URL (with the status/size/content-type/hash/
    technologies the URL-probe already stored — no re-fetching) to the endpoints/secrets/
    imports/exports/references extracted from its body, plus the library it fingerprints
    as. This is what replaces the bare "JS Files: N" list with a real inventory.
    """
    by_source: dict[str, list[Mapping[str, Any]]] = {}
    for endpoint in javascript_endpoints:
        by_source.setdefault(str(endpoint.get("source_url") or ""), []).append(endpoint)
    probe = probe_index if probe_index is not None else _build_probe_index(urls)

    rows: list[dict[str, Any]] = []
    for url in urls:
        path = str(url.get("path") or "")
        if not path.lower().endswith((".js", ".mjs")):
            continue
        raw_url = str(url.get("raw_url") or "")
        normalized = str(url.get("normalized_url") or "")
        display_url = normalized or raw_url
        # endpoints are keyed by the raw JS URL the js-endpoints plugin fetched
        related = by_source.get(raw_url, []) or by_source.get(normalized, [])

        endpoints: list[dict[str, Any]] = []  # present / unknown (shown by default)
        dead_endpoints: list[dict[str, Any]] = []  # confirmed dead (behind "Show Dead")
        secrets: list[dict[str, Any]] = []
        imports: list[str] = []
        exports: list[str] = []
        references: list[str] = []
        for endpoint in related:
            category = str(endpoint.get("category") or "")
            value = str(endpoint.get("endpoint") or "")
            if category in _JS_SECRET_CATEGORIES:
                secrets.append({"category": category, "value": value})
            elif category in _JS_IMPORT_CATEGORIES:
                imports.append(value)
            elif category in _JS_EXPORT_CATEGORIES:
                exports.append(value)
            elif category in _JS_REFERENCE_CATEGORIES:
                references.append(value)
            else:
                # Validate the extracted endpoint against probe data (item 6). Resolve a
                # relative endpoint against the JS file's origin so it can match a probed
                # URL; endpoints that were never probed stay "unknown" (shown), only the
                # confirmed-dead ones are moved behind the "Show Dead" toggle.
                absolute = urljoin(display_url, value) if "://" not in value else value
                status_code, _ctype = probe.get(absolute, probe.get(value, (None, None)))
                row = {
                    "category": category,
                    "endpoint": value,
                    "status_code": status_code,
                    "liveness": liveness_label(status_code),
                }
                (endpoints if keep_in_inventory(status_code) else dead_endpoints).append(row)

        fingerprint = fingerprint_js_library(display_url)
        rows.append(
            {
                "filename": _js_filename(display_url),
                "url": display_url,
                "status_code": url.get("status_code"),
                "content_type": url.get("content_type"),
                "size": url.get("content_length"),
                "hash": url.get("content_hash"),
                "source_plugins": url.get("source_plugins") or [],
                "technology": fingerprint[0] if fingerprint else None,
                "technologies": url.get("technologies") or [],
                "endpoint_count": len(endpoints),
                "dead_endpoint_count": len(dead_endpoints),
                "secret_count": len(secrets),
                "import_count": len(imports),
                "export_count": len(exports),
                "reference_count": len(references),
                "endpoints": endpoints,
                "dead_endpoints": dead_endpoints,
                "secrets": secrets,
                "imports": sorted(set(imports)),
                "exports": sorted(set(exports)),
                "references": sorted(set(references)),
                # Actionable intel = endpoints, secrets, or referenced URLs. Generic
                # import/export tokens alone are module plumbing, not a discovery.
                "has_intelligence": bool(endpoints or dead_endpoints or secrets or references),
                "aliases": [],
            }
        )
    rows.sort(
        key=lambda r: (
            not r["has_intelligence"],
            -int(r["secret_count"]),
            -int(r["endpoint_count"]),
            str(r["url"]),
        )
    )
    return _merge_js_aliases(rows)


def _merge_js_aliases(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Collapse byte-identical JS served under several URLs (CDN aliases, cache-busting
    query strings) into one row keyed by content hash, listing the other URLs as
    ``aliases``. Rows without a hash, or whose content differs, are never merged — distinct
    versions stay distinct. Input is sorted intel-first, so the canonical row is always the
    one carrying the extracted intelligence."""
    merged: list[dict[str, Any]] = []
    by_hash: dict[str, dict[str, Any]] = {}
    for row in rows:
        digest = row.get("hash")
        canonical = by_hash.get(str(digest)) if digest else None
        if canonical is None:
            if digest:
                by_hash[str(digest)] = row
            merged.append(row)
            continue
        canonical["aliases"].append(row["url"])
    return merged


_API_AUTH_RE = re.compile(r"(?i)/(auth|login|logout|oauth|token|session|signin|sso|jwt)\b")
# js-endpoint categories that represent an API call, mapped to (type, confidence, method).
_JS_API_CATEGORIES: dict[str, tuple[str, int, str]] = {
    "rest_api": ("REST", 75, "GET"),
    "graphql": ("GraphQL", 80, "POST"),
    "swagger": ("OpenAPI/Swagger", 85, "GET"),
    "fetch_call": ("REST", 60, "GET"),
    "axios_call": ("REST", 62, "GET"),
    "websocket": ("WebSocket", 78, "WS"),
}
# classified-URL categories that represent an API surface: (type, confidence, method).
_URL_API_CATEGORIES: dict[str, tuple[str, int, str]] = {
    "swagger": ("OpenAPI/Swagger", 90, "GET"),
    "graphql": ("GraphQL", 85, "POST"),
    "rest": ("REST", 80, "GET"),
    "api": ("REST", 70, "GET"),
    "soap": ("SOAP", 80, "POST"),
}


def _infer_api_auth(endpoint: str) -> str:
    return "auth" if _API_AUTH_RE.search(endpoint) else "unknown"


def api_inventory(
    classified_urls: Mapping[str, Sequence[Any]],
    javascript_endpoints: Sequence[Mapping[str, Any]] = (),
    urls: Sequence[Mapping[str, Any]] = (),
    api_endpoints: Sequence[Mapping[str, Any]] = (),
    *,
    include_dead: bool = False,
    probe_index: ProbeIndex | None = None,
) -> list[dict[str, Any]]:
    """Consolidate the API surface (Swagger/OpenAPI/SOAP/GraphQL/REST) discovered across
    the URL classifier and JavaScript extraction into one deduplicated inventory, each
    row carrying method/type/auth/params/source/confidence **plus HTTP status + liveness**.

    Dead endpoints (probed ``404``/``410``/``5xx``) are excluded by default (item 5); pass
    ``include_dead=True`` to keep them. Every row still carries ``status_code`` and
    ``liveness`` (alive/redirect/unauthorized/forbidden/unknown) so the report can display
    and filter by them.
    """
    params_by_url: dict[str, list[str]] = {}
    probe = probe_index if probe_index is not None else _build_probe_index(urls)
    for url in urls:
        normalized = str(url.get("normalized_url") or url.get("raw_url") or "")
        if normalized:
            params_by_url[normalized] = [str(k) for k in (url.get("query_keys") or [])]

    # Keyed by (endpoint, method) so distinct methods on the same path stay distinct rows
    # (the mandate's "preserve distinct methods"); same (endpoint, method) from several
    # sources is merged.
    grouped: dict[tuple[str, str], dict[str, Any]] = {}

    def add(
        endpoint: str,
        api_type: str,
        method: str,
        source: str,
        confidence: int,
        *,
        params: Sequence[str] = (),
        auth: bool | None = None,
        spec_version: str | None = None,
        validation: str | None = None,
    ) -> None:
        endpoint = str(endpoint or "").strip()
        if not endpoint:
            return
        key = (endpoint, method)
        row = grouped.get(key)
        # Preserve the URL's parameter order, then append any spec-supplied ones.
        merged_params = list(dict.fromkeys([*params_by_url.get(endpoint, []), *params]))
        if auth is None:
            auth_label = _infer_api_auth(endpoint)
        else:
            auth_label = "auth" if auth else _infer_api_auth(endpoint)
        if row is None:
            grouped[key] = {
                "endpoint": endpoint,
                "type": api_type,
                "method": method,
                "auth": auth_label,
                "params": merged_params,
                "sources": {source},
                "confidence": confidence,
                "spec_version": spec_version,
                "validation": validation or "candidate",
            }
        else:
            row["sources"].add(source)
            row["params"] = list(dict.fromkeys([*row["params"], *merged_params]))
            if auth_label == "auth":
                row["auth"] = "auth"
            row["spec_version"] = row.get("spec_version") or spec_version
            if validation == "confirmed":
                row["validation"] = "confirmed"
            if confidence > int(row["confidence"]):
                row["confidence"] = confidence
                row["type"] = api_type

    for category, (api_type, confidence, method) in _URL_API_CATEGORIES.items():
        for url in classified_urls.get(category, []):
            add(str(url), api_type, method, "url-classifier", confidence)

    for endpoint in javascript_endpoints:
        mapping = _JS_API_CATEGORIES.get(str(endpoint.get("category")))
        if mapping is None:
            continue
        api_type, confidence, method = mapping
        add(str(endpoint.get("endpoint")), api_type, method, "javascript", confidence)

    # Normalized API endpoints (OpenAPI/Swagger/GraphQL from the crawler) carry method,
    # parameters, auth, and spec version directly.
    for api in api_endpoints:
        add(
            str(api.get("endpoint")),
            str(api.get("api_type") or "REST"),
            str(api.get("method") or "GET"),
            str(api.get("source") or "api"),
            int(api.get("confidence") or 70),
            params=[str(p) for p in (api.get("parameters") or [])],
            auth=bool(api.get("auth_indicator")),
            spec_version=api.get("spec_version"),
            validation=str(api.get("validation") or "candidate"),
        )

    rows: list[dict[str, Any]] = []
    for row in grouped.values():
        row["sources"] = sorted(row["sources"])
        row["source"] = ", ".join(row["sources"])
        status_code, _ctype = probe.get(str(row["endpoint"]), (None, None))
        row["status_code"] = status_code
        row["liveness"] = liveness_label(status_code)
        if include_dead or keep_in_inventory(status_code):
            rows.append(row)
    # Present endpoints first (alive/redirect/auth), then unknown; highest confidence within.
    rows.sort(
        key=lambda r: (
            0 if r["liveness"] != "unknown" else 1,
            -int(r["confidence"]),
            str(r["endpoint"]),
        )
    )
    return rows


def osint_summary(entries: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Roll up employee/organization OSINT entries: counts by kind, the correlated people,
    and per-kind value lists for the report's Employee OSINT section."""
    by_kind: Counter[str] = Counter(str(e.get("kind")) for e in entries)

    def values_of(kind: str) -> list[str]:
        return sorted({str(e.get("value")) for e in entries if e.get("kind") == kind})

    people = correlate_people(
        [
            {"kind": e.get("kind"), "value": e.get("value"), "handle": e.get("handle")}
            for e in entries
        ]
    )
    return {
        "total": len(entries),
        "by_kind": [{"label": k, "count": c} for k, c in by_kind.most_common()],
        "people": people,
        "people_count": len(people),
        "emails": values_of("email"),
        "linkedin": values_of("linkedin"),
        "github": values_of("github"),
        "gitlab": values_of("gitlab"),
        "twitter": values_of("twitter"),
        "phones": values_of("phone"),
        "companies": values_of("company"),
    }


def api_endpoint_summary(classified_urls: Mapping[str, Sequence[Any]]) -> dict[str, Any]:
    """Counts of API-flavoured URL categories (for the API Endpoints section)."""
    def count(category: str) -> int:
        return len(classified_urls.get(category, []))

    return {
        "api": count("api"),
        "rest": count("rest"),
        "graphql": count("graphql"),
        "swagger": count("swagger"),
        "webhook": count("webhook"),
        "total": count("api") + count("rest") + count("graphql") + count("swagger"),
    }


def wordpress_summary(cms_detections: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Aggregate WordPress enumeration details across hosts (opt-in ``--wpscan-enum``)."""
    wp = [c for c in cms_detections if str(c.get("cms_name")) == "WordPress"]
    versions: set[str] = set()
    themes: Counter[str] = Counter()
    plugins: Counter[str] = Counter()
    rest_api = xmlrpc = 0
    for detection in wp:
        if detection.get("version"):
            versions.add(str(detection["version"]))
        details = detection.get("details") or {}
        if not isinstance(details, Mapping):
            continue
        if details.get("theme"):
            themes[str(details["theme"])] += 1
        for plugin in details.get("plugins") or []:
            plugins[str(plugin)] += 1
        rest_api += bool(details.get("rest_api"))
        xmlrpc += bool(details.get("xmlrpc"))
    return {
        "hosts": len(wp),
        "versions": sorted(versions),
        "top_themes": [{"label": n, "count": c} for n, c in themes.most_common(10)],
        "top_plugins": [{"label": n, "count": c} for n, c in plugins.most_common(15)],
        "rest_api_exposed": rest_api,
        "xmlrpc_enabled": xmlrpc,
    }


def discovery_timeline(plugin_runs: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Chronological plugin completions with a running total of items — the report's
    discovery timeline."""
    finished = [run for run in plugin_runs if run.get("finished_at")]
    finished.sort(key=lambda run: str(run.get("finished_at")))
    timeline: list[dict[str, Any]] = []
    cumulative = 0
    for run in finished:
        items = int(run.get("output_lines") or 0)
        cumulative += items
        timeline.append(
            {
                "plugin": run.get("plugin_name"),
                "stage": run.get("stage"),
                "finished_at": run.get("finished_at"),
                "items": items,
                "cumulative": cumulative,
            }
        )
    return timeline


def extension_histogram(urls: Iterable[Mapping[str, Any]], limit: int = 12) -> list[dict[str, Any]]:
    """Top file extensions across collected URLs (from each URL's path)."""
    counter: Counter[str] = Counter()
    for url in urls:
        path = str(url.get("path") or "")
        basename = path.rsplit("/", 1)[-1]
        if "." not in basename:
            continue
        ext = basename.rsplit(".", 1)[-1].lower()
        if ext and len(ext) <= 8 and ext.isalnum():
            counter[ext] += 1
    return [{"label": ext, "count": count} for ext, count in counter.most_common(limit)]


# --------------------------------------------------------------------------------------
# Technology merge + confidence
# --------------------------------------------------------------------------------------

# Strength weights per source — a fingerprint from a dedicated engine outranks a header
# guess, and multiple independent sources agreeing raises confidence.
_SOURCE_WEIGHT = {
    "whatweb": 45,
    "webanalyze": 40,
    "httpx": 35,
    "js-libraries": 32,
    "header-inference": 25,
}

# Friendly "detected by" labels for the technology page — maps a raw source_plugin to the
# signal it represents (the spec's "✓ WhatWeb ✓ WebAnalyze ✓ JavaScript ✓ HTTP Headers").
_SOURCE_LABELS = {
    "whatweb": "WhatWeb",
    "webanalyze": "WebAnalyze",
    "httpx": "httpx",
    "js-libraries": "JavaScript",
    "header-inference": "HTTP Headers",
    "cookie-inference": "Cookies",
    "cms-detection": "HTML",
}


def _normalize_tech_name(name: str) -> str:
    return re.sub(r"\s+", " ", name.strip()).strip("/")


def merge_technologies(technologies: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Collapse per-(host, source) technology rows into one row per technology name,
    merging the hosts/sources/versions that observed it and assigning a confidence
    score. This is what satisfies "combine multiple sources, merge duplicates, assign
    confidence" without a schema change — provenance is preserved from the raw rows.
    """
    grouped: dict[str, dict[str, Any]] = {}
    for tech in technologies:
        raw_name = str(tech.get("name") or "").strip()
        if not raw_name:
            continue
        name = _normalize_tech_name(raw_name)
        key = name.lower()
        entry = grouped.setdefault(
            key,
            {
                "name": name,
                "category": tech.get("category"),
                "versions": set(),
                "sources": set(),
                "hosts": set(),
            },
        )
        if not entry["category"] and tech.get("category"):
            entry["category"] = tech.get("category")
        if tech.get("version"):
            entry["versions"].add(str(tech["version"]))
        if tech.get("source_plugin"):
            entry["sources"].add(str(tech["source_plugin"]))
        if tech.get("host_url"):
            entry["hosts"].add(str(tech["host_url"]))

    merged: list[dict[str, Any]] = []
    for entry in grouped.values():
        sources = sorted(entry["sources"])
        hosts = sorted(entry["hosts"])
        versions = sorted(entry["versions"])
        score = _confidence_score(sources, hosts, versions)
        merged.append(
            {
                "name": entry["name"],
                "category": entry["category"],
                "versions": versions,
                "version": versions[0] if versions else None,
                "sources": sources,
                "detected_by": [_SOURCE_LABELS.get(source, source) for source in sources],
                "hosts": hosts,
                "host_count": len(hosts),
                "confidence": score,
                "confidence_label": _confidence_label(score),
            }
        )
    merged.sort(key=lambda t: (-t["confidence"], -t["host_count"], t["name"].lower()))
    return merged


def _confidence_score(
    sources: Sequence[str], hosts: Sequence[str], versions: Sequence[str]
) -> int:
    if not sources:
        return 0
    score = max(_SOURCE_WEIGHT.get(source, 20) for source in sources)
    for source in sources:
        # each additional corroborating source adds a diminished bump
        score += min(_SOURCE_WEIGHT.get(source, 20), 20) // 2
    if versions:
        score += 15
    if len(hosts) > 1:
        score += 8
    return min(score, 99)


def _confidence_label(score: int) -> str:
    if score >= 75:
        return "high"
    if score >= 50:
        return "medium"
    return "low"


# --------------------------------------------------------------------------------------
# Header-based technology inference (adds "multiple sources" cheaply, works retroactively)
# --------------------------------------------------------------------------------------

# Cookie-name -> technology. Recon fingerprints only.
_COOKIE_SIGNATURES: list[tuple[re.Pattern[str], str, str]] = [
    (re.compile(r"^phpsessid", re.I), "PHP", "Programming Language"),
    (re.compile(r"laravel_session|xsrf-token", re.I), "Laravel", "Web Framework"),
    (re.compile(r"^csrftoken|^sessionid$", re.I), "Django", "Web Framework"),
    (re.compile(r"^_rails|^_session_id", re.I), "Ruby on Rails", "Web Framework"),
    (re.compile(r"^jsessionid", re.I), "Java", "Programming Language"),
    (re.compile(r"asp\.net_sessionid|\.aspnetcore|\.aspnet", re.I), "ASP.NET", "Web Framework"),
    (re.compile(r"^wordpress_|^wp-|wp_lang", re.I), "WordPress", "CMS"),
    (re.compile(r"^connect\.sid", re.I), "Express", "Web Framework"),
    (re.compile(r"_shopify|secure_customer_sig", re.I), "Shopify", "Ecommerce"),
    (re.compile(r"^ci_session", re.I), "CodeIgniter", "Web Framework"),
    (re.compile(r"^frontend|^adminhtml", re.I), "Magento", "Ecommerce"),
]

# Header-name -> (technology, category). Value may refine the name/version.
_HEADER_CDN_SIGNATURES: list[tuple[str, str]] = [
    ("cf-ray", "Cloudflare"),
    ("cf-cache-status", "Cloudflare"),
    ("x-amz-cf-id", "Amazon CloudFront"),
    ("x-amz-cf-pop", "Amazon CloudFront"),
    ("x-akamai-transformed", "Akamai"),
    ("x-akamai-request-id", "Akamai"),
    ("x-fastly-request-id", "Fastly"),
    ("x-vercel-id", "Vercel"),
    ("x-nf-request-id", "Netlify"),
    ("x-github-request-id", "GitHub Pages"),
    ("x-goog-generation", "Google Cloud Storage"),
]

_VERSION_RE = re.compile(r"^([A-Za-z0-9_.+ -]+?)[/ ]v?([0-9][0-9A-Za-z.\-]*)$")


def _split_product_version(value: str) -> tuple[str, str | None]:
    value = value.strip()
    match = _VERSION_RE.match(value)
    if match:
        return match.group(1).strip(), match.group(2).strip()
    return value, None


def _lower_header_map(headers: Mapping[str, Any]) -> dict[str, str]:
    """Normalize header keys to lowercase hyphenated form for stable lookups
    (httpx sometimes emits ``content_type`` where a browser shows ``Content-Type``)."""
    normalized: dict[str, str] = {}
    for key, value in headers.items():
        norm = str(key).strip().lower().replace("_", "-")
        normalized[norm] = str(value)
    return normalized


def infer_technologies_from_hosts(hosts: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Derive technology fingerprints from HTTP response headers/cookies already stored on
    each host. Emits rows shaped like the technology table (``source_plugin`` =
    ``header-inference``) so they merge with engine-detected tech in ``merge_technologies``.
    """
    results: list[dict[str, Any]] = []

    def add(host_url: str, name: str, category: str | None, version: str | None = None) -> None:
        results.append(
            {
                "host_url": host_url,
                "name": name,
                "category": category,
                "version": version,
                "source_plugin": "header-inference",
            }
        )

    for host in hosts:
        host_url = str(host.get("url") or "")
        headers = host.get("headers") or {}
        if not host_url or not isinstance(headers, Mapping):
            continue
        h = _lower_header_map(headers)

        if server := h.get("server"):
            product, version = _split_product_version(server)
            if product:
                add(host_url, product, "Web Server", version)
        if powered := h.get("x-powered-by"):
            for chunk in re.split(r"[;,]", powered):
                product, version = _split_product_version(chunk)
                if product:
                    add(host_url, product, "Framework", version)
        if generator := h.get("x-generator"):
            product, version = _split_product_version(generator)
            if product:
                add(host_url, product, "CMS", version)
        if "x-drupal-cache" in h or "x-drupal-dynamic-cache" in h:
            add(host_url, "Drupal", "CMS")
        if "x-shopify-stage" in h or "x-shopid" in h:
            add(host_url, "Shopify", "Ecommerce")
        if aspnet := h.get("x-aspnet-version"):
            add(host_url, "ASP.NET", "Framework", aspnet)

        for header_name, tech_name in _HEADER_CDN_SIGNATURES:
            if header_name in h:
                add(host_url, tech_name, "CDN")

        cookie_value = h.get("set-cookie", "")
        cookie_names = re.findall(r"(?:^|,\s*)([A-Za-z0-9_.\-]+)=", cookie_value)
        for cookie_name in cookie_names:
            for pattern, tech_name, category in _COOKIE_SIGNATURES:
                if pattern.match(cookie_name):
                    add(host_url, tech_name, category)

    return results


# --------------------------------------------------------------------------------------
# Security-header posture
# --------------------------------------------------------------------------------------

# (header, short label) — the headers a recon report should show present/absent per host.
_SECURITY_HEADERS: list[tuple[str, str]] = [
    ("strict-transport-security", "HSTS"),
    ("content-security-policy", "CSP"),
    ("x-frame-options", "X-Frame-Options"),
    ("x-content-type-options", "X-Content-Type-Options"),
    ("referrer-policy", "Referrer-Policy"),
    ("permissions-policy", "Permissions-Policy"),
    ("cross-origin-opener-policy", "COOP"),
    ("cross-origin-resource-policy", "CORP"),
]


def security_header_report(hosts: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Per-host present/missing breakdown of the key security headers, plus a rollup of
    how many live hosts are missing each one (an at-a-glance recon posture signal)."""
    rows: list[dict[str, Any]] = []
    missing_counter: Counter[str] = Counter()
    live_with_headers = 0

    for host in hosts:
        if not host.get("is_live", True):
            continue
        headers = host.get("headers") or {}
        if not isinstance(headers, Mapping) or not headers:
            continue
        live_with_headers += 1
        h = _lower_header_map(headers)
        present: list[str] = []
        missing: list[str] = []
        for header_key, label in _SECURITY_HEADERS:
            if header_key in h:
                present.append(label)
            else:
                missing.append(label)
                missing_counter[label] += 1
        rows.append(
            {
                "host_url": host.get("url"),
                "present": present,
                "missing": missing,
                "score": round(100 * len(present) / len(_SECURITY_HEADERS)),
            }
        )

    rows.sort(key=lambda r: r["score"])
    summary = [
        {"label": label, "count": missing_counter[label]}
        for _, label in _SECURITY_HEADERS
        if missing_counter.get(label)
    ]
    return {"rows": rows, "missing_summary": summary, "hosts_analyzed": live_with_headers}


# --------------------------------------------------------------------------------------
# Email-security posture (SPF / DMARC / DKIM / MX / CAA)
# --------------------------------------------------------------------------------------


def email_security_report(
    dns_by_subdomain: Mapping[str, Sequence[Mapping[str, Any]]],
) -> dict[str, Any]:
    """Extract email-authentication posture from resolved DNS records.

    SPF/DMARC/DKIM/MX/CAA are all attack-surface intelligence: their presence, values,
    and gaps tell a recon operator about mail infrastructure and hijack exposure.
    """
    spf: list[str] = []
    dmarc: list[str] = []
    dkim_selectors: list[str] = []
    mx: list[str] = []
    caa: list[str] = []

    for subdomain, records in dns_by_subdomain.items():
        for record in records:
            rtype = str(record.get("record_type") or "").upper()
            value = str(record.get("value") or "")
            if rtype == "TXT":
                low = value.lower()
                if "v=spf1" in low:
                    spf.append(value.strip('"'))
                elif "v=dmarc1" in low:
                    dmarc.append(value.strip('"'))
                elif "_domainkey" in subdomain.lower() or "v=dkim1" in low:
                    dkim_selectors.append(subdomain)
            elif rtype == "MX":
                mx.append(value)
            elif rtype == "CAA":
                caa.append(value)

    def _dedup(values: Iterable[str]) -> list[str]:
        return sorted(set(v for v in values if v))

    spf = _dedup(spf)
    dmarc = _dedup(dmarc)
    dkim_selectors = _dedup(dkim_selectors)
    mx = _dedup(mx)
    caa = _dedup(caa)

    return {
        "checks": [
            {"name": "SPF", "present": bool(spf), "records": spf},
            {"name": "DMARC", "present": bool(dmarc), "records": dmarc},
            {"name": "DKIM", "present": bool(dkim_selectors), "records": dkim_selectors},
            {"name": "MX", "present": bool(mx), "records": mx},
            {"name": "CAA", "present": bool(caa), "records": caa},
        ]
    }


# --------------------------------------------------------------------------------------
# Cloud-asset grouping
# --------------------------------------------------------------------------------------


def cloud_asset_report(
    ips: Sequence[Mapping[str, Any]],
    findings: Sequence[Mapping[str, Any]],
    cloud_assets: Sequence[Mapping[str, Any]] = (),
    *,
    org_tokens: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    """Group resolved IPs by cloud provider / CDN and assemble the cloud storage-bucket
    inventory from both the interesting findings and the dedicated ``cloud_asset`` table.

    Attribution (false-positive defence): bucket discovery permutes generic tokens
    (``assets``, ``media``, enumerated subdomain labels) that collide with buckets owned by
    unrelated third parties. When ``org_tokens`` is supplied (the target's distinctive name
    tokens — see :mod:`application.services.attribution`), buckets whose name is *not*
    attributable to the target are moved out of the primary ``storage_buckets`` inventory
    into a separate ``unattributed_buckets`` list and never inflate ``public_bucket_count``.
    A bucket that reached the findings feed is attributable by construction (the plugin only
    emits findings for attributable public buckets). With no ``org_tokens`` (the default),
    nothing is filtered, so existing callers are unaffected.

    Backward-compatible: the ``providers`` / ``cdn_ip_count`` / ``storage_buckets`` keys
    keep their original shape (``storage_buckets`` rows still carry ``evidence``/``note``),
    while ``cloud_assets`` is an optional third source and new ``bucket_count`` /
    ``public_bucket_count`` / ``provider_inventory`` keys back the richer Phase 16 UI.
    """
    by_provider: dict[str, list[Mapping[str, Any]]] = {}
    cdn_ips: list[Mapping[str, Any]] = []
    for ip in ips:
        provider = ip.get("cloud_provider")
        if provider:
            by_provider.setdefault(str(provider), []).append(ip)
        if ip.get("is_cdn"):
            cdn_ips.append(ip)

    bucket_assets = [a for a in cloud_assets if a.get("asset_type") == "bucket"]

    # storage_buckets: cloud_asset rows (rich: exposure/permissions/region) + findings
    # (legacy/other-plugin source), deduped by evidence. The cloud_asset source is added
    # FIRST so that when a public bucket appears as both a cloud_asset row and its own
    # interesting-finding (the bucket plugin emits both), the richer row wins the dedup.
    # Every bucket row carries the SAME complete field set — url / name / provider /
    # region / exposure (visibility) / status_code (detection status) — regardless of
    # which source it came from, so the report never has to render a blank cell. Missing
    # values are ``None`` and become a "Not Detected" label in the UI, never a bare "—".
    buckets: list[dict[str, Any]] = []
    seen_bucket_evidence: set[str] = set()
    for a in bucket_assets:
        identifier = str(a.get("identifier") or "")
        url = str(a.get("url") or "")
        evidence = url or identifier
        if not evidence or evidence in seen_bucket_evidence:
            continue
        seen_bucket_evidence.add(evidence)
        exposure = str(a.get("exposure") or "unknown")
        perms = list(a.get("permissions") or [])
        note = f"{exposure} ({', '.join(perms)})" if perms else exposure
        # With no org tokens (default), attribution is not assessed and every bucket is kept
        # in the primary inventory. With tokens, a generic name-collision is flagged so it
        # can be split out below.
        attributable = (not org_tokens) or is_attributable(identifier, org_tokens)
        buckets.append(
            {
                "evidence": evidence,
                "note": note,
                "name": a.get("identifier"),
                "provider": a.get("provider"),
                "exposure": exposure,
                "permissions": perms,
                "region": a.get("region"),
                "url": url or identifier,
                "status_code": a.get("status_code"),
                "discovery_method": a.get("discovery_method"),
                "attributable": attributable,
            }
        )
    for f in findings:
        if f.get("finding_type") != "cloud_storage_bucket":
            continue
        evidence = str(f.get("evidence") or "")
        if not evidence or evidence in seen_bucket_evidence:
            continue
        seen_bucket_evidence.add(evidence)
        buckets.append(
            {
                "evidence": evidence,
                "note": f.get("note"),
                "name": None,
                "provider": None,
                "exposure": "unknown",
                "permissions": [],
                "region": None,
                "url": evidence,
                "status_code": None,
                "discovery_method": "finding",
                # The bucket plugin only emits a finding for an attributable public bucket,
                # so a finding-sourced row is attributable by construction.
                "attributable": True,
            }
        )

    providers = [
        {"provider": provider, "count": len(entries), "ips": [e["address"] for e in entries]}
        for provider, entries in sorted(by_provider.items(), key=lambda kv: -len(kv[1]))
    ]

    # Per-provider inventory (Assets / CDN IPs / Origin IPs / Buckets / Exposure / Owner /
    # Origin hosts) — the commercial-ASM drill-down view. IP counts come from the
    # authoritative ``ip_address`` table; the ``cloud_asset`` cdn_ip/origin_ip rows add
    # reverse-DNS origin hosts + owner, and surface providers found only via PTR.
    buckets_by_provider: dict[str, list[Mapping[str, Any]]] = {}
    for a in bucket_assets:
        buckets_by_provider.setdefault(str(a.get("provider") or "unknown"), []).append(a)
    ip_assets_by_provider: dict[str, list[Mapping[str, Any]]] = {}
    for a in cloud_assets:
        if a.get("asset_type") in ("cdn_ip", "origin_ip"):
            ip_assets_by_provider.setdefault(str(a.get("provider") or "unknown"), []).append(a)

    inventory: list[dict[str, Any]] = []
    providers_seen = set(by_provider) | set(buckets_by_provider) | set(ip_assets_by_provider)
    for provider in sorted(providers_seen):
        provider_ips = by_provider.get(provider, [])
        provider_ip_assets = ip_assets_by_provider.get(provider, [])
        provider_buckets = buckets_by_provider.get(provider, [])
        if provider_ips:
            # ip_address table is authoritative when it knows this provider.
            cdn_count = sum(1 for ip in provider_ips if ip.get("is_cdn"))
            origin_count = len(provider_ips) - cdn_count
            addresses = [ip["address"] for ip in provider_ips]
        else:
            # Provider surfaced only via cloud_asset ip-rows (e.g. PTR-classified).
            cdn_count = sum(1 for a in provider_ip_assets if a.get("asset_type") == "cdn_ip")
            origin_count = sum(1 for a in provider_ip_assets if a.get("asset_type") == "origin_ip")
            addresses = [str(a.get("identifier")) for a in provider_ip_assets]
        exposures = {str(b.get("exposure") or "unknown") for b in provider_buckets}
        # None (not "—") when there are no buckets to assess — the UI renders it as a
        # "No buckets" / "Not Detected" label rather than an orphaned em-dash.
        provider_exposure: str | None = (
            "public"
            if "public" in exposures
            else "private"
            if "private" in exposures
            else "unknown"
            if provider_buckets
            else None
        )
        origin_hosts = sorted(
            {str(a.get("hostname")) for a in provider_ip_assets if a.get("hostname")}
        )
        owner = next((a.get("owner") for a in provider_ip_assets if a.get("owner")), None)
        inventory.append(
            {
                "provider": provider,
                "assets": len(addresses) + len(provider_buckets),
                "cdn_ips": cdn_count,
                "origin_ips": origin_count,
                "buckets": len(provider_buckets),
                "exposure": provider_exposure,
                "owner": owner,
                "ips": addresses,
                "origin_hosts": origin_hosts,
            }
        )
    inventory.sort(key=lambda row: -int(row["assets"]))

    # Split name-collisions (generic bucket names owned by strangers) out of the primary
    # inventory so the report never presents them — or their "public" exposure — as the
    # target's. With no org tokens every row is attributable, so this is a no-op split.
    attributable_buckets = [b for b in buckets if b.get("attributable", True)]
    unattributed_buckets = [b for b in buckets if not b.get("attributable", True)]

    return {
        "providers": providers,
        "cdn_ip_count": len(cdn_ips),
        "storage_buckets": attributable_buckets,
        "bucket_count": len(attributable_buckets),
        "public_bucket_count": sum(
            1 for b in attributable_buckets if b.get("exposure") == "public"
        ),
        "unattributed_buckets": unattributed_buckets,
        "unattributed_bucket_count": len(unattributed_buckets),
        "provider_inventory": inventory,
    }


# --------------------------------------------------------------------------------------
# Subdomain-takeover fingerprints (recon signal only, never confirmation)
# --------------------------------------------------------------------------------------

# CNAME target substring -> the third-party service it points at. Presence of a dangling
# CNAME to these is the classic takeover fingerprint; this flags the *fingerprint*, it
# does not attempt or confirm a takeover.
_TAKEOVER_FINGERPRINTS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\.s3[.-][a-z0-9-]*\.amazonaws\.com$|\.s3\.amazonaws\.com$", re.I), "AWS S3"),
    (re.compile(r"\.cloudfront\.net$", re.I), "AWS CloudFront"),
    (re.compile(r"\.elasticbeanstalk\.com$", re.I), "AWS Elastic Beanstalk"),
    (re.compile(r"\.github\.io$", re.I), "GitHub Pages"),
    (re.compile(r"\.herokudns\.com$|\.herokuapp\.com$", re.I), "Heroku"),
    (re.compile(r"\.azurewebsites\.net$|\.cloudapp\.net$|\.cloudapp\.azure\.com$", re.I), "Azure"),
    (re.compile(r"\.trafficmanager\.net$", re.I), "Azure Traffic Manager"),
    (re.compile(r"\.blob\.core\.windows\.net$", re.I), "Azure Blob Storage"),
    (re.compile(r"\.ghost\.io$", re.I), "Ghost"),
    (re.compile(r"\.fastly\.net$", re.I), "Fastly"),
    (re.compile(r"\.pantheonsite\.io$", re.I), "Pantheon"),
    (re.compile(r"\.wpengine\.com$", re.I), "WP Engine"),
    (re.compile(r"\.zendesk\.com$", re.I), "Zendesk"),
    (re.compile(r"\.surge\.sh$", re.I), "Surge.sh"),
    (re.compile(r"\.bitbucket\.io$", re.I), "Bitbucket"),
    (re.compile(r"\.readthedocs\.io$", re.I), "Read the Docs"),
    (re.compile(r"\.netlify\.app$|\.netlify\.com$", re.I), "Netlify"),
    (re.compile(r"\.shopify\.com$|myshopify\.com$", re.I), "Shopify"),
    (re.compile(r"\.statuspage\.io$", re.I), "Statuspage"),
    (re.compile(r"\.desk\.com$", re.I), "Desk"),
    (re.compile(r"\.unbounce\.com$", re.I), "Unbounce"),
]


def takeover_candidates(
    dns_by_subdomain: Mapping[str, Sequence[Mapping[str, Any]]],
) -> list[dict[str, Any]]:
    """Flag subdomains whose CNAME points at a third-party service known for dangling
    takeover fingerprints. This is a lead for manual verification, not a confirmation."""
    candidates: list[dict[str, Any]] = []
    for subdomain, records in dns_by_subdomain.items():
        for record in records:
            if str(record.get("record_type") or "").upper() != "CNAME":
                continue
            target = str(record.get("value") or "").rstrip(".")
            for pattern, service in _TAKEOVER_FINGERPRINTS:
                if pattern.search(target):
                    candidates.append(
                        {
                            "subdomain": subdomain,
                            "cname": target,
                            "service": service,
                            "note": f"CNAME → {service}; verify for dangling takeover",
                        }
                    )
                    break
    candidates.sort(key=lambda c: c["subdomain"])
    return candidates


# --------------------------------------------------------------------------------------
# DNS + plugin timeline
# --------------------------------------------------------------------------------------


def dns_type_histogram(
    dns_by_subdomain: Mapping[str, Sequence[Mapping[str, Any]]],
) -> list[dict[str, Any]]:
    counter: Counter[str] = Counter()
    for records in dns_by_subdomain.values():
        for record in records:
            counter[str(record.get("record_type") or "?")] += 1
    return [
        {"label": rtype, "count": count} for rtype, count in counter.most_common()
    ]


def plugin_timeline(plugin_runs: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Per-plugin duration rollup for the Performance view, sorted slowest first."""
    rows: list[dict[str, Any]] = [
        {
            "plugin": run.get("plugin_name"),
            "stage": run.get("stage"),
            "status": run.get("status"),
            "duration_seconds": run.get("duration_seconds") or 0.0,
            "items": run.get("output_lines") or 0,
            "started_at": run.get("started_at"),
            "finished_at": run.get("finished_at"),
        }
        for run in plugin_runs
    ]
    rows.sort(key=lambda r: r["duration_seconds"], reverse=True)
    return rows


# --------------------------------------------------------------------------------------
# Risk model — the risk-first rollup that leads the dashboard
# --------------------------------------------------------------------------------------

# Human-readable titles for each interesting-finding type, used in the ranked risk list.
_FINDING_TITLES: dict[str, str] = {
    "git_exposure": "Exposed .git directory",
    "env_exposure": "Exposed .env / environment file",
    "backup_file": "Exposed backup file",
    "config_exposure": "Exposed configuration file",
    "hidden_file": "Exposed hidden file",
    "interesting_extension": "Interesting file exposed",
    "admin_panel": "Admin panel",
    "login_page": "Login page",
    "api_docs": "API documentation exposed",
    "cloud_storage_bucket": "Public cloud storage bucket",
    "devops_tool": "Exposed DevOps tool",
    "database_console": "Exposed database console",
    "status_page": "Status / health endpoint",
    "phpinfo_exposure": "phpinfo() exposed",
    "docker_kubernetes": "Docker / Kubernetes exposure",
    "oauth_sso": "OAuth / SSO endpoint",
    "webhook_endpoint": "Webhook endpoint",
    "sensitive_file": "Sensitive file exposed",
}


def _finding_title(finding_type: str | None) -> str:
    key = str(finding_type or "")
    return _FINDING_TITLES.get(key, key.replace("_", " ").title() or "Finding")


def _risk_item(
    severity: Severity,
    title: str,
    category: str,
    evidence: Any,
    *,
    url: Any = None,
    source: Any = None,
    detail: Any = None,
) -> dict[str, Any]:
    return {
        "severity": severity.value,
        "rank": severity_rank(severity),
        "title": title,
        "category": category,
        "evidence": None if evidence is None else str(evidence),
        "url": None if url is None else str(url),
        "source": None if source is None else str(source),
        "detail": None if detail is None else str(detail),
    }


def risk_summary(
    findings: Sequence[Mapping[str, Any]],
    secrets: Sequence[Mapping[str, Any]] = (),
    takeover: Sequence[Mapping[str, Any]] = (),
    *,
    top: int = 40,
) -> dict[str, Any]:
    """Risk-first rollup for the dashboard hero: every recon exposure (interesting findings,
    detected secrets, takeover leads) banded by ``Severity`` into counts, a 0-100 risk score,
    a worst-severity posture label, and a ranked ``items`` list (most urgent first).

    Recon signal only — a triage aid for where to start manual testing, never a confirmed
    vulnerability verdict. All severities come from the shared ``risk_model`` service so this
    can never disagree with the severity a plugin recorded for the same exposure.
    """
    items: list[dict[str, Any]] = []

    for f in findings:
        sev = finding_severity(f)
        items.append(
            _risk_item(
                sev,
                _finding_title(f.get("finding_type")),
                "Exposure",
                f.get("evidence"),
                url=f.get("url"),
                source=f.get("source_plugin"),
                detail=f.get("note"),
            )
        )

    for s in secrets:
        sev = severity_for_secret(s.get("severity") if isinstance(s.get("severity"), str) else None)
        stype = str(s.get("secret_type") or "credential")
        items.append(
            _risk_item(
                sev,
                f"{stype} secret exposed",
                "Secret",
                s.get("masked_value"),
                source=s.get("source_plugin"),
                detail=s.get("source"),
            )
        )

    for t in takeover:
        items.append(
            _risk_item(
                TAKEOVER_SEVERITY,
                "Possible subdomain takeover",
                "Takeover",
                t.get("subdomain"),
                source="dns",
                detail=t.get("note"),
            )
        )

    counts = {sev.value: 0 for sev in SEVERITY_ORDER}
    score = 0
    for item in items:
        counts[item["severity"]] += 1
        score += severity_weight(item["severity"])
    score = min(100, score)

    posture = "Clean"
    for sev in SEVERITY_ORDER:
        if counts[sev.value]:
            posture = {
                "critical": "Severe",
                "high": "Elevated",
                "medium": "Moderate",
                "low": "Low",
                "info": "Informational",
            }[sev.value]
            break

    items.sort(key=lambda i: (-int(i["rank"]), str(i["title"])))
    return {
        "counts": counts,
        "total": len(items),
        "actionable": sum(v for k, v in counts.items() if k != "info"),
        "score": score,
        "posture": posture,
        "items": items[:top],
    }


def _rec(
    severity: Severity, title: str, detail: str, count: int, nav: str
) -> dict[str, Any]:
    return {
        "severity": severity.value,
        "rank": severity_rank(severity),
        "title": title,
        "detail": detail,
        "count": count,
        "nav": nav,
    }


def recommendations(
    findings: Sequence[Mapping[str, Any]],
    secrets: Sequence[Mapping[str, Any]],
    takeover: Sequence[Mapping[str, Any]],
    classified_urls: Mapping[str, Sequence[Any]],
    cloud: Mapping[str, Any],
    security_summary: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """Turn the discovered surface into a ranked list of concrete next testing actions.

    Each recommendation is emitted only when its trigger is actually present, carries the
    count that justifies it, and links to the report section holding the evidence. Recon
    guidance for a human tester — it suggests *what to test*, never performs it.
    """
    recs: list[dict[str, Any]] = []

    def cat_count(*names: str) -> int:
        seen: set[str] = set()
        for name in names:
            for u in classified_urls.get(name, ()):
                seen.add(str(u))
        return len(seen)

    exposure_types = {"env_exposure", "git_exposure", "backup_file", "config_exposure"}
    exposed = [f for f in findings if str(f.get("finding_type")) in exposure_types]
    if exposed:
        worst = max((finding_severity(f) for f in exposed),
                    key=severity_rank)
        recs.append(_rec(
            worst, "Review exposed source & configuration",
            "Retrieve and inspect the exposed .git/.env/backup/config artifacts, then rotate "
            "any credentials they leak.", len(exposed), "#sensitive"))

    if secrets:
        worst = max((severity_for_secret(str(s.get("severity"))) for s in secrets),
                    key=severity_rank)
        recs.append(_rec(
            worst, "Validate and rotate exposed credentials",
            "Confirm the credential-shaped strings are live, then rotate them. ReconMatrix "
            "never validates secrets against their provider.", len(secrets), "#secrets"))

    public_buckets = int(cloud.get("public_bucket_count") or 0)
    if public_buckets:
        recs.append(_rec(
            Severity.HIGH, "Review public storage buckets",
            "Enumerate the ACLs and contents of the publicly listable buckets for sensitive "
            "objects.", public_buckets, "#cloud"))

    if takeover:
        recs.append(_rec(
            TAKEOVER_SEVERITY, "Verify dangling CNAMEs for takeover",
            "Check whether the third-party targets are unclaimed and can be registered to "
            "hijack the subdomain.", len(takeover), "#takeover"))

    admin = cat_count("admin")
    if admin:
        recs.append(_rec(
            Severity.MEDIUM, "Probe authorization on admin interfaces",
            "Test access control and default credentials on the discovered administrative "
            "surfaces.", admin, "#admin"))

    api = cat_count("api", "rest", "graphql", "swagger")
    if api:
        recs.append(_rec(
            Severity.MEDIUM, "Test API authorization",
            "Enumerate object-level and function-level authorization; run GraphQL "
            "introspection where exposed.", api, "#api_inventory"))

    upload = cat_count("upload")
    if upload:
        recs.append(_rec(
            Severity.MEDIUM, "Test file-upload restrictions",
            "Attempt content-type, extension, and size bypasses on the upload endpoints.",
            upload, "#upload"))

    login = cat_count("login", "auth")
    if login:
        recs.append(_rec(
            Severity.LOW, "Test authentication flows",
            "Review session management, rate limiting, and password-reset logic on the "
            "authentication entry points.", login, "#login"))

    cdn_ips = int(cloud.get("cdn_ip_count") or 0)
    if cdn_ips:
        recs.append(_rec(
            Severity.LOW, "Attempt origin-IP discovery behind the CDN",
            "The surface is fronted by a CDN — hunt for the origin IP to bypass edge "
            "protections during testing.", cdn_ips, "#cloud"))

    missing = security_summary.get("missing") or []
    hosts_missing = sum(int(m.get("count") or 0) for m in missing if isinstance(m, Mapping))
    if hosts_missing:
        recs.append(_rec(
            Severity.LOW, "Review security-header posture",
            "Multiple hosts are missing key HTTP security headers (HSTS/CSP/frame options).",
            hosts_missing, "#security_headers"))

    recs.sort(key=lambda r: (-int(r["rank"]), -int(r["count"])))
    return recs


_SENSITIVE_FINDING_TYPES = frozenset(
    {"env_exposure", "git_exposure", "backup_file", "config_exposure", "sensitive_file"}
)
_TECH_RISK_FINDING_TYPES = frozenset(
    {"devops_tool", "database_console", "phpinfo_exposure", "docker_kubernetes"}
)


def _risk_level(score: int) -> str:
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Medium"
    if score > 0:
        return "Low"
    return "None"


def risk_dimensions(
    findings: Sequence[Mapping[str, Any]],
    secrets: Sequence[Mapping[str, Any]] = (),
    takeover: Sequence[Mapping[str, Any]] = (),
    cloud: Mapping[str, Any] | None = None,
    security_summary: Mapping[str, Any] | None = None,
    classified_urls: Mapping[str, Sequence[Any]] | None = None,
    technologies: Sequence[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """Break the recon exposure into per-dimension risk scores (Secrets, Sensitive Files,
    Cloud, Authentication, Technology) plus an overall exposure score + posture.

    Each dimension is a 0-100 band built from the shared severity model, so it never
    disagrees with the risk rollup. Recon-attention scoring — potential impact if the
    exposure is real, never a confirmed vulnerability verdict.
    """
    cloud = cloud or {}
    security_summary = security_summary or {}
    classified_urls = classified_urls or {}

    secret_score = min(
        100, sum(severity_weight(severity_for_secret(str(s.get("severity")))) for s in secrets)
    )
    sensitive = [f for f in findings if str(f.get("finding_type")) in _SENSITIVE_FINDING_TYPES]
    sensitive_score = min(
        100,
        sum(severity_weight(finding_severity(f)) for f in sensitive),
    )

    public_buckets = int(cloud.get("public_bucket_count") or 0)
    total_buckets = int(cloud.get("bucket_count") or 0)
    cloud_score = min(
        100, public_buckets * 30 + max(0, total_buckets - public_buckets) * 4 + len(takeover) * 20
    )

    def cat_count(*names: str) -> int:
        return sum(len(classified_urls.get(name, ())) for name in names)

    admin_login = cat_count("admin", "login", "auth")
    missing = security_summary.get("missing") or []
    hosts_missing = sum(int(m.get("count") or 0) for m in missing if isinstance(m, Mapping))
    auth_score = min(100, admin_login * 4 + hosts_missing * 2)

    tech_findings = [f for f in findings if str(f.get("finding_type")) in _TECH_RISK_FINDING_TYPES]
    tech_score = min(100, len(technologies) * 3 + len(tech_findings) * 20)

    raw: list[tuple[str, int, int]] = [
        ("Secrets", secret_score, len(secrets)),
        ("Sensitive Files", sensitive_score, len(sensitive)),
        ("Cloud", cloud_score, public_buckets),
        ("Authentication", auth_score, admin_login),
        ("Technology", tech_score, len(technologies)),
    ]
    dimensions: list[dict[str, Any]] = [
        {"name": name, "score": score, "count": count, "level": _risk_level(score)}
        for name, score, count in raw
    ]

    scores = [score for _name, score, _count in raw]
    exposure = min(100, round(max(scores) * 0.6 + (sum(scores) / len(scores)) * 0.4))
    posture = {
        "Critical": "Severe",
        "High": "Elevated",
        "Medium": "Moderate",
        "Low": "Low",
        "None": "Minimal",
    }[_risk_level(exposure)]
    return {"dimensions": dimensions, "exposure_score": exposure, "posture": posture}
