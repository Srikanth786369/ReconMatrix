"""Context-aware directory expansion rules (docs/ARCHITECTURE.md section 3).

Two pure pieces of intelligence the adaptive directory plugin uses to probe *smartly*
instead of brute-forcing everything:

* :func:`expand_children` — given a directory that actually resolved (e.g. ``/admin``),
  the high-value child paths worth checking next (``/admin/login``, ``/admin/backup`` …).
  Keyed off the directory's last segment, so it recurses naturally (``/admin/api`` expands
  by its ``api`` segment). Returns nothing for uninteresting segments — this is what keeps
  the recursion targeted rather than a blind walk.
* :func:`detect_frameworks` + :func:`framework_paths` — map detected technologies/CMS to a
  framework-specific candidate path set (Laravel/Django/Rails/Node/WordPress/… ), so the
  probe list adapts to the stack instead of using one generic wordlist.

Recon only: these are *candidate paths to check for existence*, never exploits.
"""

from __future__ import annotations

from collections.abc import Iterable

# A resolved directory whose last segment is one of these keywords is expanded with the
# listed children. Keys are singular; lookups also try the de-pluralized segment so
# ``/uploads`` matches ``upload``.
INTERESTING_CHILDREN: dict[str, tuple[str, ...]] = {
    "admin": (
        "login", "api", "test", "debug", "private", "uploads", "files", "backup",
        "config", "users", "settings", "dashboard",
    ),
    "upload": ("private", "tmp", "images", "backup", "archive", "test", "files"),
    "api": ("v1", "v2", "v3", "docs", "swagger", "health", "status", "users", "admin", "internal"),
    "backup": ("db", "sql", "old", "archive", "files"),
    "file": ("private", "backup", "tmp", "archive"),
    "config": ("dev", "prod", "local", "backup"),
    "dashboard": ("admin", "api", "settings", "users"),
    "manage": ("users", "settings", "admin", "api"),
    "user": ("admin", "settings", "profile", "api"),
    "private": ("backup", "files", "config", "keys"),
    "dev": ("api", "test", "debug", "config"),
    "test": ("api", "debug", "upload"),
    "internal": ("api", "admin", "tools"),
    "portal": ("admin", "login", "api"),
}

# Detected-technology / CMS name fragments (lowercased substring match) -> framework key.
FRAMEWORK_SIGNATURES: dict[str, tuple[str, ...]] = {
    "laravel": ("laravel",),
    "django": ("django",),
    "rails": ("rails", "ruby on rails"),
    "node": ("express", "node.js", "nodejs"),
    "wordpress": ("wordpress", "woocommerce"),
    "drupal": ("drupal",),
    "joomla": ("joomla",),
    "nextjs": ("next.js", "nextjs"),
    "react": ("react",),
    "angular": ("angular",),
    "vue": ("vue.js", "vue", "nuxt"),
    "spring": ("spring boot", "spring"),
    "aspnet": ("asp.net", "iis", "kestrel"),
    "flask": ("flask", "werkzeug"),
}

# Framework-specific high-value paths to probe on a host running that stack.
FRAMEWORK_PATHS: dict[str, tuple[str, ...]] = {
    "laravel": (
        "/telescope", "/horizon", "/storage/logs/laravel.log", "/vendor/", "/login",
        "/register", "/_ignition/health-check", "/api/user",
    ),
    "django": (
        "/admin/", "/admin/login/", "/static/admin/", "/__debug__/", "/accounts/login/",
        "/django-admin/", "/api/",
    ),
    "rails": ("/rails/info/routes", "/rails/info/properties", "/sidekiq", "/admin", "/assets/"),
    "node": ("/debug", "/status", "/health", "/api", "/admin", "/server-status"),
    "wordpress": (
        "/wp-admin/", "/wp-login.php", "/wp-json/", "/wp-json/wp/v2/users",
        "/wp-content/uploads/", "/xmlrpc.php",
    ),
    "drupal": (
        "/user/login", "/admin/", "/CHANGELOG.txt", "/core/CHANGELOG.txt",
        "/sites/default/files/",
    ),
    "joomla": ("/administrator/", "/administrator/index.php", "/configuration.php.bak"),
    "nextjs": ("/_next/", "/_next/static/", "/api/", "/api/auth/session"),
    "react": ("/static/js/", "/manifest.json", "/asset-manifest.json"),
    "angular": ("/main.js", "/assets/", "/ngsw.json"),
    "vue": ("/js/app.js", "/_nuxt/"),
    "spring": (
        "/actuator", "/actuator/health", "/actuator/env", "/actuator/mappings",
        "/swagger-ui.html", "/v2/api-docs", "/h2-console",
    ),
    "aspnet": ("/elmah.axd", "/trace.axd", "/web.config", "/swagger/", "/api/"),
    "flask": ("/console", "/api", "/debug"),
}


def _segments(path: str) -> list[str]:
    return [s for s in path.strip("/").split("/") if s]


def _children_for_segment(segment: str) -> tuple[str, ...]:
    segment = segment.lower()
    children = INTERESTING_CHILDREN.get(segment)
    if children is None and segment.endswith("s"):
        children = INTERESTING_CHILDREN.get(segment[:-1])  # uploads -> upload
    return children or ()


def is_expandable(path: str) -> bool:
    """Whether ``path``'s last segment is a keyword we know worthwhile children for."""
    segments = _segments(path)
    return bool(segments) and bool(_children_for_segment(segments[-1]))


def expand_children(path: str) -> list[str]:
    """High-value child paths of a resolved directory, e.g. ``/admin`` ->
    ``[/admin/api, /admin/login, ...]``. Empty when the directory isn't interesting."""
    segments = _segments(path)
    if not segments:
        return []
    children = _children_for_segment(segments[-1])
    if not children:
        return []
    base = "/" + "/".join(segments)
    return [f"{base}/{child}" for child in children]


def detect_frameworks(technology_names: Iterable[str]) -> set[str]:
    """Map detected technology / CMS names to framework keys (for :func:`framework_paths`)."""
    lowered = [str(name).lower() for name in technology_names if name]
    frameworks: set[str] = set()
    for framework, fragments in FRAMEWORK_SIGNATURES.items():
        if any(fragment in name for name in lowered for fragment in fragments):
            frameworks.add(framework)
    return frameworks


def framework_paths(frameworks: Iterable[str]) -> list[str]:
    """The de-duplicated, sorted candidate paths for the detected frameworks."""
    paths: set[str] = set()
    for framework in frameworks:
        paths.update(FRAMEWORK_PATHS.get(framework, ()))
    return sorted(paths)
