"""Structured extraction from screenshot OCR text (docs/ARCHITECTURE.md section 9).

Turns the raw text tesseract recognizes in a page screenshot into intelligence: contact
emails, phone numbers, version strings, framework/product names, login/admin/error
indicators, and internal hostnames. Pure and regex-based over already-extracted text — the
plugin runs tesseract; this module makes the result useful. Recon signal only.
"""

from __future__ import annotations

import re

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"(?<!\d)(?:\+?\d[\d\s().-]{7,}\d)(?!\d)")
_VERSION_RE = re.compile(
    r"\b([A-Za-z][A-Za-z0-9.+_-]{1,30})[/ ]v?(\d+\.\d+(?:\.\d+)?)\b"
)
_INTERNAL_HOST_RE = re.compile(
    r"\b([a-z0-9][a-z0-9-]{1,60}\.(?:local|internal|corp|lan|intranet|test|dev|localdomain))\b",
    re.I,
)

# Product/framework names worth flagging if they appear verbatim on a page.
_FRAMEWORKS = (
    "wordpress", "drupal", "joomla", "magento", "django", "laravel", "grafana", "kibana",
    "jenkins", "gitlab", "phpmyadmin", "tomcat", "jira", "confluence", "nginx", "apache",
    "kubernetes", "swagger", "graphql", "prometheus", "sonarqube", "nextcloud",
)

# (indicator, pattern) — security-relevant UI states an analyst wants surfaced.
_INDICATORS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("login_form", re.compile(r"(?i)\b(log\s?in|sign\s?in|username|password|remember me)\b")),
    ("admin_panel", re.compile(r"(?i)\b(admin(istration)?|control panel|dashboard|console)\b")),
    (
        "error",
        re.compile(
            r"(?i)(stack ?trace|traceback|fatal error|uncaught exception|"
            r"undefined index|sqlstate|warning:\s|notice:\s|500 internal server)"
        ),
    ),
    ("default_page", re.compile(r"(?i)(welcome to nginx|apache2 default|it works!|index of /)")),
)

_MAX_ITEMS = 25


def _dedupe(values: list[str], limit: int = _MAX_ITEMS) -> list[str]:
    seen: dict[str, None] = {}
    for value in values:
        cleaned = value.strip()
        if cleaned:
            seen.setdefault(cleaned, None)
    return list(seen)[:limit]


def extract_from_ocr(text: str) -> dict[str, list[str]]:
    """Extract structured intelligence from OCR text: emails, phones, versions, frameworks,
    UI indicators, and internal hostnames (each deduplicated and bounded)."""
    if not text or not text.strip():
        return {}
    lowered = text.lower()

    emails = _dedupe(_EMAIL_RE.findall(text))
    phones = _dedupe(
        [p.strip() for p in _PHONE_RE.findall(text) if sum(c.isdigit() for c in p) >= 9]
    )
    versions = _dedupe([f"{name} {ver}" for name, ver in _VERSION_RE.findall(text)])
    frameworks = _dedupe([fw for fw in _FRAMEWORKS if fw in lowered])
    internal_hosts = _dedupe(
        [m if isinstance(m, str) else m[0] for m in _INTERNAL_HOST_RE.findall(text)]
    )
    indicators = _dedupe([name for name, pattern in _INDICATORS if pattern.search(text)])

    result = {
        "emails": emails,
        "phones": phones,
        "versions": versions,
        "frameworks": frameworks,
        "indicators": indicators,
        "internal_hosts": internal_hosts,
    }
    return {key: value for key, value in result.items() if value}
