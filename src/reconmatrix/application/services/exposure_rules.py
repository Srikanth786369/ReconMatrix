"""Sensitive-file / exposure ruleset — curated high-value paths (git, backups, env,
config, and well-known sensitive files) plus the content-validation that decides whether
a ``200`` is a *real* exposure or just a single-page-app catch-all.

Pure and dependency-free so the whole thing is unit-testable without a network. The probe
plugin does the fetching and feeds each response here for classification.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

_HTML_MARKER = re.compile(r"<!doctype html|<html[\s>]|<head[\s>]|<body[\s>]", re.I)
_GIT_REF = re.compile(r"^(?:ref:\s*refs/|[0-9a-f]{40}\b)")
_ENV_LINE = re.compile(r"(?m)^\s*[A-Z][A-Z0-9_]{2,}\s*=")
_XML_MARKER = re.compile(
    r"<\?xml|<urlset|<sitemapindex|<cross-domain-policy|<access-policy", re.I
)
_CONFIG_MARKER = re.compile(
    r"<\?php|password|secret|api[_-]?key|db_|database|services:|apiVersion|<configuration",
    re.I,
)


@dataclass(frozen=True, slots=True)
class ExposureRule:
    path: str
    finding_type: str  # a FindingType value
    severity: str  # critical | high | medium | low | info
    kind: str  # selects the validator (see is_exposed)


# Static curated paths. Ordered git → env → config → backup → sensitive.
EXPOSURE_RULES: tuple[ExposureRule, ...] = (
    # --- Git exposure (13.4) ---
    ExposureRule("/.git/HEAD", "git_exposure", "high", "git_head"),
    ExposureRule("/.git/config", "git_exposure", "high", "git_config"),
    ExposureRule("/.git/index", "git_exposure", "high", "binary"),
    ExposureRule("/.git/logs/HEAD", "git_exposure", "high", "git_head"),
    ExposureRule("/.git/packed-refs", "git_exposure", "medium", "text"),
    ExposureRule("/.gitignore", "hidden_file", "low", "text"),
    # --- Environment / config files (13.6) ---
    ExposureRule("/.env", "env_exposure", "critical", "env"),
    ExposureRule("/.env.local", "env_exposure", "critical", "env"),
    ExposureRule("/.env.production", "env_exposure", "critical", "env"),
    ExposureRule("/.env.development", "env_exposure", "critical", "env"),
    ExposureRule("/.env.backup", "env_exposure", "critical", "env"),
    ExposureRule("/.env.old", "env_exposure", "critical", "env"),
    ExposureRule("/config.php", "config_exposure", "high", "config"),
    ExposureRule("/settings.py", "config_exposure", "high", "config"),
    ExposureRule("/application.properties", "config_exposure", "high", "config"),
    ExposureRule("/config.yml", "config_exposure", "high", "config"),
    ExposureRule("/config.yaml", "config_exposure", "high", "config"),
    ExposureRule("/docker-compose.yml", "config_exposure", "high", "config"),
    ExposureRule("/web.config", "config_exposure", "high", "config"),
    ExposureRule("/.aws/credentials", "config_exposure", "critical", "text"),
    ExposureRule("/wp-config.php.bak", "config_exposure", "critical", "text"),
    # --- Backup / archive files (13.5) ---
    ExposureRule("/backup.zip", "backup_file", "high", "binary"),
    ExposureRule("/backup.sql", "backup_file", "high", "text"),
    ExposureRule("/backup.tar.gz", "backup_file", "high", "binary"),
    ExposureRule("/database.sql", "backup_file", "high", "text"),
    ExposureRule("/dump.sql", "backup_file", "high", "text"),
    ExposureRule("/db.sql", "backup_file", "high", "text"),
    ExposureRule("/www.zip", "backup_file", "high", "binary"),
    ExposureRule("/site.zip", "backup_file", "high", "binary"),
    # --- Well-known sensitive files (13.8) ---
    ExposureRule("/robots.txt", "sensitive_file", "info", "robots"),
    ExposureRule("/security.txt", "sensitive_file", "info", "text"),
    ExposureRule("/.well-known/security.txt", "sensitive_file", "info", "text"),
    ExposureRule("/sitemap.xml", "sensitive_file", "info", "xml"),
    ExposureRule("/crossdomain.xml", "sensitive_file", "low", "xml"),
    ExposureRule("/clientaccesspolicy.xml", "sensitive_file", "low", "xml"),
    ExposureRule("/humans.txt", "sensitive_file", "info", "text"),
    ExposureRule("/manifest.json", "sensitive_file", "info", "json"),
    ExposureRule("/ads.txt", "sensitive_file", "info", "text"),
    ExposureRule("/.well-known/assetlinks.json", "sensitive_file", "info", "json"),
    ExposureRule(
        "/.well-known/apple-app-site-association", "sensitive_file", "info", "json"
    ),
)

# Backup filenames worth trying that are derived from the target name.
_BACKUP_SUFFIXES = (".zip", ".tar.gz", ".sql", ".bak", ".rar", ".7z", ".old", ".backup")


def backup_candidates(domain: str) -> list[ExposureRule]:
    """Backup-file rules derived from the target domain (``example.com.zip``, ...)."""
    domain = domain.strip().lower().rstrip(".")
    if not domain:
        return []
    label = domain.split(".")[0]
    stems = {domain, domain.replace(".", "_"), label}
    rules: list[ExposureRule] = []
    seen: set[str] = set()
    for stem in stems:
        for suffix in _BACKUP_SUFFIXES:
            path = f"/{stem}{suffix}"
            if path not in seen:
                seen.add(path)
                kind = "text" if suffix in (".sql", ".old", ".bak") else "binary"
                rules.append(ExposureRule(path, "backup_file", "high", kind))
    return rules


def _looks_like_html(body: str) -> bool:
    return bool(_HTML_MARKER.search(body[:2000]))


def is_exposed(rule: ExposureRule, status: int, content_type: str, body: str) -> bool:
    """Decide whether a probe response is a genuine exposure (not an SPA catch-all).

    The core defence against false positives: a ``200`` that returns the site's HTML shell
    is *not* an exposed ``.env`` — the content has to actually look like the thing.
    """
    if status != 200:
        return False
    ctype = content_type.lower()
    kind = rule.kind

    if kind == "git_head":
        return bool(_GIT_REF.match(body.strip()))
    if kind == "git_config":
        return "[core]" in body or "[remote " in body
    if kind == "env":
        return not _looks_like_html(body) and bool(_ENV_LINE.search(body))
    if kind == "config":
        return not _looks_like_html(body) and bool(_CONFIG_MARKER.search(body))
    if kind == "json":
        try:
            json.loads(body)
        except (json.JSONDecodeError, ValueError):
            return False
        return True
    if kind == "xml":
        return bool(_XML_MARKER.search(body[:500]))
    if kind == "robots":
        return not _looks_like_html(body) and bool(
            re.search(r"(?i)user-agent\s*:|disallow\s*:|sitemap\s*:", body)
        )
    if kind == "binary":
        # An archive/index served as HTML is the catch-all page, not the file.
        return "text/html" not in ctype and not _looks_like_html(body)
    # kind == "text": any non-HTML 200 body with content
    return not _looks_like_html(body) and bool(body.strip())


_WILDCARD_POLICY = re.compile(r"""(?i)(?:domain|uri)\s*=\s*["']\*["']""")


def content_severity(rule: ExposureRule, body: str) -> str:
    """Severity of a confirmed hit judged on its *content*, not just its path. A Flash /
    Silverlight cross-domain policy is only worth noting when it grants a wildcard
    (``domain="*"`` / ``uri="*"``); a restrictive one is a standard file → info."""
    if rule.path in ("/crossdomain.xml", "/clientaccesspolicy.xml"):
        return "low" if _WILDCARD_POLICY.search(body) else "info"
    return rule.severity
