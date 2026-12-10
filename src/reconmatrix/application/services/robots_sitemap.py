"""robots.txt / sitemap.xml intelligence (docs/ARCHITECTURE.md sections 11-12).

Rather than just noting that a ``robots.txt`` or ``sitemap.xml`` exists, this parses them:

* ``robots.txt`` — the ``Disallow``/``Allow`` rules and ``Sitemap:`` references. The paths a
  site deliberately hides from crawlers (``/admin``, ``/api``, ``/backup`` …) are exactly the
  ones worth a look, so interesting rules are flagged.
* ``sitemap.xml`` — every ``<loc>`` (following ``<sitemapindex>`` nesting one level), with its
  ``<lastmod>``/``<priority>``. These are server-advertised URLs, a high-signal seed set.

Pure parsers only; the plugin does the fetching and scope-checks discovered hosts.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from xml.etree import ElementTree

# Path fragments that make a robots/sitemap entry worth surfacing.
_INTERESTING_PATH_RE = re.compile(
    r"(?i)(admin|login|signin|sign-in|api|graphql|upload|download|backup|config|"
    r"\.git|\.env|private|internal|dashboard|manage|secret|passwo?rd|token|debug|"
    r"staging|wp-admin|/user|/account|console|phpmyadmin)"
)


@dataclass(slots=True)
class RobotsAnalysis:
    disallow: list[str] = field(default_factory=list)
    allow: list[str] = field(default_factory=list)
    sitemaps: list[str] = field(default_factory=list)
    interesting: list[str] = field(default_factory=list)


@dataclass(slots=True)
class SitemapEntry:
    loc: str
    lastmod: str | None = None
    priority: str | None = None


def is_interesting_path(path: str) -> bool:
    return bool(_INTERESTING_PATH_RE.search(path))


def _dedupe(values: list[str]) -> list[str]:
    seen: dict[str, None] = {}
    for value in values:
        if value:
            seen.setdefault(value, None)
    return list(seen)


def parse_robots(text: str) -> RobotsAnalysis:
    """Parse a robots.txt into its Disallow/Allow/Sitemap rules + the interesting subset."""
    disallow: list[str] = []
    allow: list[str] = []
    sitemaps: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        value = value.strip()
        if not value:
            continue
        if key == "disallow":
            disallow.append(value)
        elif key == "allow":
            allow.append(value)
        elif key == "sitemap":
            sitemaps.append(value)
    disallow, allow, sitemaps = _dedupe(disallow), _dedupe(allow), _dedupe(sitemaps)
    interesting = _dedupe([p for p in (*disallow, *allow) if is_interesting_path(p)])
    return RobotsAnalysis(
        disallow=disallow, allow=allow, sitemaps=sitemaps, interesting=interesting
    )


def _local(tag: str) -> str:
    return tag.split("}")[-1].lower()


def parse_sitemap(xml: str) -> tuple[list[SitemapEntry], list[str]]:
    """Parse a sitemap. Returns ``(url_entries, nested_sitemap_urls)`` — a ``<sitemapindex>``
    yields nested sitemap URLs to follow, a ``<urlset>`` yields the URL entries."""
    try:
        root = ElementTree.fromstring(xml)
    except ElementTree.ParseError:
        return [], []

    if _local(root.tag) == "sitemapindex":
        nested = [
            (child.text or "").strip()
            for entry in root
            for child in entry
            if _local(child.tag) == "loc" and child.text
        ]
        return [], _dedupe(nested)

    entries: list[SitemapEntry] = []
    for url in root:
        loc: str | None = None
        lastmod: str | None = None
        priority: str | None = None
        for child in url:
            local = _local(child.tag)
            text = (child.text or "").strip()
            if local == "loc" and text:
                loc = text
            elif local == "lastmod":
                lastmod = text or None
            elif local == "priority":
                priority = text or None
        if loc:
            entries.append(SitemapEntry(loc=loc, lastmod=lastmod, priority=priority))
    return entries, []
