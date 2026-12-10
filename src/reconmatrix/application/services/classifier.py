"""Rule-based URL classification (see docs/ARCHITECTURE.md section 5).

A single URL can match multiple categories (e.g. ``/api/v1/login`` is both API and
LOGIN) — this runs once per URL as its own pipeline stage after URL collection.
"""

from __future__ import annotations

import re

from reconmatrix.core.domain.url import URL
from reconmatrix.core.enums import URLCategory

_PATH_KEYWORD_RULES: list[tuple[URLCategory, re.Pattern[str]]] = [
    (
        URLCategory.ADMIN,
        re.compile(r"/(admin|administrator|manage|dashboard|cpanel|wp-admin)(/|$)", re.I),
    ),
    (URLCategory.LOGIN, re.compile(r"/(login|signin|sign-in|log-in)(/|$)", re.I)),
    (URLCategory.LOGOUT, re.compile(r"/(logout|signout|sign-out|log-out)(/|$)", re.I)),
    (URLCategory.REGISTER, re.compile(r"/(register|signup|sign-up|create-account)(/|$)", re.I)),
    (
        URLCategory.FORGOT_PASSWORD,
        re.compile(r"forgot[-_]?password|password[-_]?reset|reset[-_]?password", re.I),
    ),
    (URLCategory.AUTH, re.compile(r"/(auth|oauth|sso|saml|authenticate)(/|$)", re.I)),
    (URLCategory.GRAPHQL, re.compile(r"(^|/)graphql(/|$|\?)", re.I)),
    # Match ``/swagger``, ``/swagger-ui/``, ``/openapi.json`` etc. but not ``/swaggering``
    # — so a hyphen or dot suffix is allowed, but no bare word continuation.
    (
        URLCategory.SWAGGER,
        re.compile(
            r"(^|/)(swagger|openapi|api-docs|redoc)(-[a-z0-9_-]+|\.[a-z0-9]+)?(/|$|\?)",
            re.I,
        ),
    ),
    (URLCategory.REST, re.compile(r"(^|/)api/v\d+(/|$)", re.I)),
    # Require word boundaries: match /api, /api/, /api?… but NOT /apiary, /mapi, /api-docs.
    (URLCategory.API, re.compile(r"(^|/)api(/|$|\?)", re.I)),
    # Upload / download / search: require path-segment boundaries so /upload, /upload/,
    # /uploads/ match while /upload-area, /searchbar don't.
    (URLCategory.UPLOAD, re.compile(r"(^|/)upload(s)?(/|$|\?)", re.I)),
    (URLCategory.DOWNLOAD, re.compile(r"(^|/)download(s)?(/|$|\?)", re.I)),
    (URLCategory.SEARCH, re.compile(r"(^|/)search(/|$|\?)", re.I)),
    (URLCategory.PAYMENT,
     re.compile(r"(^|/)(payment|checkout|billing|invoice|stripe|paypal)(/|$|\?)", re.I)),
    (URLCategory.CALLBACK, re.compile(r"(^|/)callback(/|$|\?)", re.I)),
    (URLCategory.WEBHOOK, re.compile(r"(^|/)webhooks?(/|$|\?)", re.I)),
    (URLCategory.ROBOTS, re.compile(r"^/robots\.txt$", re.I)),
    (URLCategory.SITEMAP, re.compile(r"sitemap.*\.xml$", re.I)),
    (URLCategory.SECURITY_TXT, re.compile(r"(/\.well-known)?/security\.txt$", re.I)),
]

# Each pattern requires a real filename segment (``/<name>.<ext>``) to avoid matching
# ``/digital-backups/`` or ``/.environment/`` as an interesting file.
_INTERESTING_PATH_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"/[^/]+\.(bak|backup|old|orig|save|swp)$", re.I),
    re.compile(r"/[^/]+\.(sql|sqlite3?|db|dump)$", re.I),
    re.compile(r"/[^/]+\.(zip|tar|gz|tgz|rar|7z)$", re.I),
    # .env as a bare dotfile, or any <name>.(ini|conf|config|yaml)
    re.compile(r"(^|/)\.env(\.[a-z0-9_-]+)?$", re.I),
    re.compile(r"/[^/]+\.(ini|conf|cfg|config|ya?ml|properties|toml)$", re.I),
    re.compile(r"(^|/)\.git(/|$)", re.I),
    re.compile(r"/[^/]+\.log$", re.I),
    re.compile(r"/(wp-config\.php|web\.config|\.htaccess|\.htpasswd)$", re.I),
]

_REDIRECT_QUERY_KEYS = {
    "redirect",
    "redirect_uri",
    "return_url",
    "returnurl",
    "next",
    "url",
    "continue",
}

_EXTENSION_CATEGORY: dict[str, URLCategory] = {
    "js": URLCategory.JAVASCRIPT,
    "mjs": URLCategory.JAVASCRIPT,
    "css": URLCategory.CSS,
    "png": URLCategory.IMAGE,
    "jpg": URLCategory.IMAGE,
    "jpeg": URLCategory.IMAGE,
    "gif": URLCategory.IMAGE,
    "svg": URLCategory.IMAGE,
    "webp": URLCategory.IMAGE,
    "ico": URLCategory.IMAGE,
    "mp4": URLCategory.MEDIA,
    "mp3": URLCategory.MEDIA,
    "webm": URLCategory.MEDIA,
    "avi": URLCategory.MEDIA,
    "mov": URLCategory.MEDIA,
    "woff": URLCategory.STATIC,
    "woff2": URLCategory.STATIC,
    "ttf": URLCategory.STATIC,
    "eot": URLCategory.STATIC,
}


def classify_url(url: URL) -> set[URLCategory]:
    categories: set[URLCategory] = set()

    # Classify the path only. Previously we also matched the stringified ``query_keys``
    # which generated false positives like ``?url=…`` or ``?redirect=/api/…`` surfacing
    # as API/REDIRECT endpoints — the redirect semantics are handled separately via the
    # dedicated ``_REDIRECT_QUERY_KEYS`` check below.
    for category, pattern in _PATH_KEYWORD_RULES:
        if pattern.search(url.path):
            categories.add(category)

    if any(pattern.search(url.path) for pattern in _INTERESTING_PATH_PATTERNS):
        categories.add(URLCategory.INTERESTING)

    if url.query_keys & _REDIRECT_QUERY_KEYS:
        categories.add(URLCategory.REDIRECT)

    basename = url.path.rsplit("/", 1)[-1]
    if "." in basename:
        extension = basename.rsplit(".", 1)[-1].lower()
        if extension in _EXTENSION_CATEGORY:
            categories.add(_EXTENSION_CATEGORY[extension])
            categories.add(URLCategory.STATIC)

    return categories
