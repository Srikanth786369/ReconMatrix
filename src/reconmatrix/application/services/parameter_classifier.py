"""Security-oriented parameter classification (docs/ARCHITECTURE.md section 5).

Buckets a query-string parameter *name* into the manual-testing categories that decide
which ``next-stage/`` target file a parameterized URL feeds (SQLMap / Dalfox / Commix /
SSRF / LFI). This is recon triage, never a vulnerability verdict: a parameter named ``id``
is a *SQLi candidate* worth manual testing, not a confirmed injection point.

Matching is per-token (see :func:`_tokenize`) so ``user_id`` / ``productId`` split into
``{user, id}`` / ``{product, id}`` and match on the meaningful token without the substring
false positives a naive ``"id" in name`` check would cause (e.g. ``id`` inside ``width``).
Multi-word keywords such as ``access_token`` also match on the normalized whole name.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from enum import StrEnum


class ParamCategory(StrEnum):
    """Security category a parameter name hints at (drives the next-stage target files)."""

    AUTH = "auth"
    USER = "user"
    SQLI = "sqli"
    XSS = "xss"
    REDIRECT = "redirect"
    SSRF = "ssrf"
    LFI = "lfi"
    COMMAND_INJECTION = "command_injection"
    UPLOAD = "upload"
    DOWNLOAD = "download"


# Keyword tables keyed by the category the parameter *name* hints at. Kept close to the
# canonical bug-bounty parameter lists (docs/ARCHITECTURE.md section 5), expanded only with
# unambiguous synonyms so the target files stay low-noise.
_PARAM_KEYWORDS: dict[ParamCategory, frozenset[str]] = {
    ParamCategory.AUTH: frozenset(
        {
            "token", "jwt", "apikey", "api_key", "access_token", "refresh_token", "session",
            "sessionid", "csrf", "xsrf", "oauth", "bearer", "auth", "authorization",
            "secret", "password", "passwd", "pwd", "otp",
        }
    ),
    ParamCategory.USER: frozenset(
        {
            "username", "user", "userid", "uname", "email", "mail", "account", "profile",
            "phone", "mobile",
        }
    ),
    ParamCategory.SQLI: frozenset(
        {
            "id", "uid", "pid", "cid", "sid", "product", "productid", "customer", "invoice",
            "order", "orderid", "sort", "filter", "catid", "itemid",
        }
    ),
    ParamCategory.XSS: frozenset(
        {
            "search", "q", "query", "keyword", "keywords", "title", "text", "message", "msg",
            "comment", "description", "desc", "content", "body",
        }
    ),
    ParamCategory.REDIRECT: frozenset(
        {
            "next", "redirect", "redirect_uri", "redirecturl", "return", "returnurl",
            "return_url", "continue", "url", "goto", "dest",
        }
    ),
    ParamCategory.SSRF: frozenset(
        {
            "url", "uri", "callback", "webhook", "proxy", "dest", "destination", "fetch",
            "host", "domain", "feed", "site", "link", "remote", "server", "target",
        }
    ),
    ParamCategory.LFI: frozenset(
        {
            "file", "filename", "page", "template", "include", "path", "doc", "document",
            "folder", "dir", "load", "read",
        }
    ),
    ParamCategory.COMMAND_INJECTION: frozenset(
        {"cmd", "command", "exec", "execute", "shell", "run", "ping", "system"}
    ),
    ParamCategory.UPLOAD: frozenset({"upload", "filename", "file"}),
    ParamCategory.DOWNLOAD: frozenset(
        {"download", "attachment", "report", "export", "backup", "invoice", "pdf"}
    ),
}

_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")
_CAMEL_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def _tokenize(name: str) -> set[str]:
    """Split a parameter name into lowercased tokens on separators and camelCase
    boundaries, plus the normalized whole name.

    ``userId`` -> ``{user, id, userid}``; ``return_url`` -> ``{return, url, return_url}``;
    ``q`` -> ``{q}``. The whole-name token lets multi-word keywords (``access_token``,
    ``api_key``) match even when their pieces are otherwise meaningless.
    """
    spaced = _CAMEL_RE.sub(" ", name.strip())
    tokens = {t for t in _TOKEN_SPLIT_RE.split(spaced.lower()) if t}
    normalized = _TOKEN_SPLIT_RE.sub("_", name.strip().lower()).strip("_")
    if normalized:
        tokens.add(normalized)
    return tokens


def classify_parameter(name: str) -> set[ParamCategory]:
    """Return every security category the parameter name matches (possibly several — a
    ``url`` parameter is both a redirect and an SSRF candidate)."""
    tokens = _tokenize(name)
    if not tokens:
        return set()
    return {category for category, keywords in _PARAM_KEYWORDS.items() if tokens & keywords}


def classify_parameters(names: Iterable[str]) -> set[ParamCategory]:
    """Union of :func:`classify_parameter` over every parameter name in a URL's query."""
    categories: set[ParamCategory] = set()
    for name in names:
        categories |= classify_parameter(name)
    return categories
