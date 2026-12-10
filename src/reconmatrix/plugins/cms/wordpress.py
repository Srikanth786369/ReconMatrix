"""WordPress enumeration helpers — pure parsers used by the CMS plugin's opt-in
``--wpscan-enum`` mode.

Enumeration only: these read publicly-served pages (homepage markup, ``readme.html``,
``/wp-json/``, ``/xmlrpc.php``) to surface the active theme, plugin slugs, version, and
which interfaces are exposed. There is no login, brute force, user enumeration, or
vulnerability probing.
"""

from __future__ import annotations

import re

_THEME_RE = re.compile(r"/wp-content/themes/([a-z0-9][a-z0-9_.-]*)/", re.I)
_PLUGIN_RE = re.compile(r"/wp-content/plugins/([a-z0-9][a-z0-9_.-]*)/", re.I)
_README_VERSION_RE = re.compile(r"Version\s+([\d.]+)", re.I)


def parse_wp_assets(body: str) -> tuple[str | None, list[str]]:
    """Extract the active theme slug and referenced plugin slugs from homepage markup."""
    theme_match = _THEME_RE.search(body)
    theme = theme_match.group(1) if theme_match else None
    plugins = sorted({match.group(1).lower() for match in _PLUGIN_RE.finditer(body)})
    return theme, plugins


def parse_readme_version(readme_html: str) -> str | None:
    """Pull the version out of a WordPress ``readme.html`` (``Version X.Y``)."""
    match = _README_VERSION_RE.search(readme_html)
    return match.group(1) if match else None


def looks_like_wordpress(body: str, generator: str) -> bool:
    """Cheap homepage-only WordPress check, used to decide whether to enumerate further."""
    return "/wp-content/" in body or "/wp-json/" in body or "wordpress" in generator.lower()
