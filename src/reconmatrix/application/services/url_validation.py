"""Central URL / HTTP-response validation engine.

Every plugin and every report aggregation decides *"is this URL actually there?"* through
this one module, so liveness is judged **consistently** across the whole framework. This is
the single source of truth that keeps the report free of:

* dead ``404``/``410``/``5xx`` endpoints presented as live API/JS surface (items 5, 6, 11);
* "soft 404s" — a ``200`` whose body is the app's ``Cannot GET`` / error / homepage shell
  rather than the resource that was asked for (item 9);
* filename-only "backup files" that don't actually exist — ``backup.sql`` that returns the
  HTML app shell, not a SQL dump (items 9, 10).

The functions here are pure and dependency-free (they take an already-fetched status code /
content-type / body), so they can be reused by the in-process probing plugins *and* by the
report aggregations that read the probe metadata back from the database — no URL is ever
fetched twice just to validate it (item 14).
"""

from __future__ import annotations

import re
from enum import StrEnum


class Liveness(StrEnum):
    """How a probed URL responded, bucketed for filtering (item 5's filter set)."""

    ALIVE = "alive"  # 2xx / 405 — present and reachable
    REDIRECT = "redirect"  # 3xx — present, moved
    UNAUTHORIZED = "unauthorized"  # 401 — present, needs auth
    FORBIDDEN = "forbidden"  # 403 — present, access denied
    DEAD = "dead"  # 404 / 410 / 5xx / other errors — not there
    UNKNOWN = "unknown"  # never probed / network failure — liveness undetermined


# Statuses that mean "the endpoint is present and reachable". 405 (Method Not Allowed) is
# kept here per item 5 — the endpoint exists, it just rejects this HTTP method.
ALIVE_STATUSES = frozenset({200, 201, 202, 203, 204, 205, 206, 226, 405})
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
# Statuses (and network failures → no status) that mean "not there / broken" — excluded by
# default from the inventories (item 5 drop-list: 404, 410, 5xx, DNS/timeout/refused).
DEAD_STATUSES = frozenset({400, 404, 406, 408, 410, 500, 502, 503, 504})

# Buckets that represent a *present* endpoint worth keeping (item 5 keep-list). REDIRECT is
# included because a 3xx still proves the endpoint exists.
_PRESENT = frozenset(
    {Liveness.ALIVE, Liveness.REDIRECT, Liveness.UNAUTHORIZED, Liveness.FORBIDDEN}
)

# Content types a genuine raw file uses. A backup/env/config/git file served as HTML is the
# single-page-app catch-all, never the file itself — the key anti-false-positive signal.
_APP_SHELL_CTYPES = ("text/html", "application/xhtml", "text/xhtml")

# Finding types whose entire premise is "this file exists and is downloadable". Only these
# require file-existence confirmation before they are reported (items 9, 10).
FILE_EXISTENCE_FINDINGS = frozenset(
    {
        "backup_file",
        "env_exposure",
        "git_exposure",
        "config_exposure",
        "sensitive_file",
        "hidden_file",
    }
)

# Finding types whose severity is only justified when the resource is *publicly readable*
# right now (item 4/5): a cloud bucket URL that merely appears in page/JS text is not a
# High-severity exposure unless a probe confirms it actually serves content. A 403/404/dead
# bucket must never be reported as High — it is dropped by the report-time re-validation.
PUBLIC_RESOURCE_FINDINGS = frozenset({"cloud_storage_bucket"})

# Body markers that betray a "soft 404" — a 200 response that is really an error/placeholder
# page (Express's ``Cannot GET /x``, a framework 404 template, a generic not-found page).
_SOFT_404 = re.compile(
    r"(?i)"
    r"cannot\s+(?:get|post|put|delete)\s|"
    r"\b404\b[^\n]{0,40}not\s+found|"
    r"page\s+not\s+found|"
    r"error\s*[:\-]?\s*404|"
    r"the\s+requested\s+url[^\n]{0,80}was\s+not\s+found|"
    r"no\s+such\s+file\s+or\s+directory|"
    r"nothing\s+here"
)


def classify_liveness(status_code: int | None) -> Liveness:
    """Bucket a probed HTTP status code (``None`` = never probed / network failure)."""
    if status_code is None:
        return Liveness.UNKNOWN
    if status_code in REDIRECT_STATUSES:
        return Liveness.REDIRECT
    if status_code == 401:
        return Liveness.UNAUTHORIZED
    if status_code == 403:
        return Liveness.FORBIDDEN
    if status_code in ALIVE_STATUSES:
        return Liveness.ALIVE
    return Liveness.DEAD


def is_alive_status(status_code: int | None) -> bool:
    """True only for the ``2xx``/``405`` "present and reachable" bucket."""
    return classify_liveness(status_code) is Liveness.ALIVE


def is_present(status_code: int | None) -> bool:
    """True when the endpoint responded and is *not* an error — the endpoint exists
    (alive, redirect, or auth-gated). ``None``/dead → False."""
    return classify_liveness(status_code) in _PRESENT


def liveness_is_alive(status_code: int | None) -> bool | None:
    """Value for a URL's tri-state ``is_alive`` field: ``True`` present, ``False`` dead,
    ``None`` unknown (never probed)."""
    liveness = classify_liveness(status_code)
    if liveness is Liveness.UNKNOWN:
        return None
    return liveness in _PRESENT


def keep_in_inventory(status_code: int | None) -> bool:
    """Default inclusion rule for the API / JS inventories: keep everything the endpoint
    responded to *except* the dead bucket (404/410/5xx). Unknown (unprobed) is kept — it may
    well be alive; it just wasn't reached — and stays filterable by the "Unknown" facet."""
    return classify_liveness(status_code) is not Liveness.DEAD


def looks_like_soft_404(body: str | None) -> bool:
    """True when a response *body* is really an error/placeholder page (``Cannot GET``,
    a 404 template, …) rather than the requested resource. For callers that have the body."""
    if not body:
        return False
    return bool(_SOFT_404.search(body[:4000]))


def looks_like_app_shell(content_type: str | None) -> bool:
    """True when a content type is the HTML app shell (``text/html``) — what a single-page
    app returns for *any* path, including one that should have been a raw file."""
    ctype = (content_type or "").lower()
    return any(marker in ctype for marker in _APP_SHELL_CTYPES)


def confirms_real_file(
    status_code: int | None, content_type: str | None, body: str | None = None
) -> bool:
    """Does this probe result confirm a **real, downloadable file** (not the app's HTML
    catch-all, not a soft 404)? This is the gate that stops filename-only "backup.sql" /
    ".env" findings from being reported when the path is just the SPA fallback (items 9, 10).

    * ``401``/``403`` → not confirmed. Access denied proves nothing was exposed; it stays an
      unvalidated candidate (see :func:`finding_verdict`), never a scored finding.
    * Not alive (dead / redirect / unknown) → not confirmed.
    * Alive but served as ``text/html`` → the app shell, not the file → not confirmed.
    * Alive with a soft-404 body (``Cannot GET``) → not confirmed.
    """
    if classify_liveness(status_code) is not Liveness.ALIVE:
        return False
    if looks_like_app_shell(content_type):
        return False
    return not (body is not None and looks_like_soft_404(body))


def confirms_public_resource(status_code: int | None, content_type: str | None) -> bool:
    """Does this probe confirm a resource that is **publicly readable right now**? Used to
    gate cloud-storage findings that came from a mere URL match (item 4/5): only a live
    ``2xx`` response whose body is real content (not the HTML app-shell catch-all) counts.

    Like :func:`confirms_real_file`, a ``401``/``403`` is never confirmation: a ``403`` bucket
    must **never** be reported as High — the "403 bucket → Info, 404 → hide" rule.
    """
    if not is_alive_status(status_code):
        return False
    return not looks_like_app_shell(content_type)


def liveness_label(status_code: int | None) -> str:
    """Human label for a status (``alive``/``redirect``/…) — what the report shows/filters."""
    return classify_liveness(status_code).value


def confirms_reachable(status_code: int | None) -> bool:
    """Does this probe confirm the resource is **reachable without authentication**? The bar
    for "reachability" claims (admin panel, devops tool, DB console, API docs, …): a ``2xx``.
    A redirect (usually to a login), ``401``/``403``, dead, or never-probed URL is not."""
    return is_alive_status(status_code)


# Verdicts for :func:`finding_verdict`.
CONFIRMED = "confirmed"
CANDIDATE = "candidate"


def _not_confirmed_reason(status_code: int | None, content_type: str | None) -> str:
    liveness = classify_liveness(status_code)
    if liveness is Liveness.UNKNOWN:
        return "not probed — existence unverified"
    if liveness is Liveness.UNAUTHORIZED:
        return "HTTP 401 — authentication required, nothing exposed"
    if liveness is Liveness.FORBIDDEN:
        return "HTTP 403 — access denied, nothing exposed"
    if liveness is Liveness.REDIRECT:
        return f"HTTP {status_code} redirect — resource not served directly"
    if liveness is Liveness.DEAD:
        return f"HTTP {status_code} — not present"
    if looks_like_app_shell(content_type):
        return f"HTTP {status_code} returned the HTML app shell (soft 404), not the file"
    return f"HTTP {status_code} — response does not confirm the claim"


def finding_verdict(
    finding_type: str, status_code: int | None, content_type: str | None
) -> tuple[str, str]:
    """Validate one URL-backed finding against its probe result. Returns ``(verdict,
    reason)`` where verdict is :data:`CONFIRMED` or :data:`CANDIDATE`.

    A filename, keyword, or URL pattern alone never confirms anything: every claim needs a
    probe that supports it. File-existence claims need a real non-HTML file; public-resource
    claims need a readable ``2xx``; every other claim (admin panel, API docs, …) needs the
    resource to be reachable (``2xx``).
    """
    if finding_type in FILE_EXISTENCE_FINDINGS:
        ok = confirms_real_file(status_code, content_type)
    elif finding_type in PUBLIC_RESOURCE_FINDINGS:
        ok = confirms_public_resource(status_code, content_type)
    else:
        ok = confirms_reachable(status_code)
    if ok:
        return CONFIRMED, f"HTTP {status_code} confirmed by probe"
    return CANDIDATE, _not_confirmed_reason(status_code, content_type)
