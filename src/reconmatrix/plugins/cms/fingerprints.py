"""CMS fingerprinting rules and the pure :func:`detect_cms` matcher.

Fingerprint-only: this inspects response headers, cookies, the ``<meta generator>`` tag,
and homepage markup for tell-tale signatures. It NEVER exploits, brute-forces, or logs in
— it only recognises what platform a site runs, exactly like WhatWeb/Wappalyzer.

Each rule contributes a weight to its CMS's confidence; independent signals (a header AND
a body reference AND a generator tag) accumulate, and a version is captured when a
signature exposes one. A CMS is only reported once its combined confidence clears
``_MIN_CONFIDENCE``, keeping single weak signals from producing false positives.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field

_MIN_CONFIDENCE = 30
_MAX_BODY_SCAN = 250_000

# Detection method → which text the rule's pattern is matched against.
_HEADER = "header"
_COOKIE = "cookie"
_GENERATOR = "generator"
_BODY = "body"


@dataclass(frozen=True, slots=True)
class _Rule:
    cms: str
    method: str
    pattern: re.Pattern[str]
    weight: int
    version_group: int | None = None


def _r(cms: str, method: str, pattern: str, weight: int, version_group: int | None = None) -> _Rule:
    return _Rule(cms, method, re.compile(pattern, re.I), weight, version_group)


# Ordered by CMS; weights: ~50 unique/strong, ~40 solid, ~30 moderate, <=15 weak.
_RULES: tuple[_Rule, ...] = (
    # WordPress
    _r("WordPress", _GENERATOR, r"WordPress(?:\s+([\d.]+))?", 50, 1),
    _r("WordPress", _BODY, r"/wp-content/", 40),
    _r("WordPress", _BODY, r"/wp-includes/", 30),
    _r("WordPress", _BODY, r"/wp-json/", 20),
    _r("WordPress", _COOKIE, r"wordpress_|wp-settings", 30),
    # Joomla
    _r("Joomla", _GENERATOR, r"Joomla!?(?:\s+([\d.]+))?", 50, 1),
    _r("Joomla", _BODY, r"/media/jui/|option=com_|/components/com_", 40),
    _r("Joomla", _BODY, r"Joomla", 15),
    # Drupal
    _r("Drupal", _HEADER, r"x-generator:\s*drupal(?:\s+([\d.]+))?", 50, 1),
    _r("Drupal", _HEADER, r"x-drupal-(?:dynamic-)?cache", 40),
    _r("Drupal", _GENERATOR, r"Drupal(?:\s+([\d.]+))?", 50, 1),
    _r("Drupal", _BODY, r"/sites/(?:default|all)/|/core/misc/drupal", 40),
    # Magento
    _r("Magento", _HEADER, r"x-magento", 45),
    _r("Magento", _BODY, r"/static/version\d+|/skin/frontend/|Mage\.Cookies|var BLANK_URL", 40),
    _r("Magento", _COOKIE, r"X-Magento|frontend=", 25),
    # Shopify
    _r("Shopify", _HEADER, r"x-shopify-stage|x-shopid|x-shardid", 50),
    _r("Shopify", _BODY, r"cdn\.shopify\.com|Shopify\.theme|shopify-features", 40),
    _r("Shopify", _COOKIE, r"_shopify_|_secure_session_id", 30),
    # Wix
    _r("Wix", _HEADER, r"x-wix-|x-seen-by", 45),
    _r("Wix", _BODY, r"static\.wixstatic\.com|wixstatic|X-Wix", 40),
    # Squarespace
    _r("Squarespace", _HEADER, r"squarespace", 45),
    _r("Squarespace", _BODY, r"static1\.squarespace\.com|squarespace\.com|Static\.SQUARESPACE", 40),
    # Ghost
    _r("Ghost", _GENERATOR, r"Ghost(?:\s+([\d.]+))?", 50, 1),
    _r("Ghost", _BODY, r"/ghost/|ghost-url|content=\"Ghost", 40),
    # TYPO3
    _r("TYPO3", _GENERATOR, r"TYPO3(?:\s+CMS)?(?:\s+([\d.]+))?", 50, 1),
    _r("TYPO3", _BODY, r"/typo3conf/|/typo3temp/|/typo3/", 40),
    # PrestaShop
    _r("PrestaShop", _COOKIE, r"PrestaShop-", 45),
    _r("PrestaShop", _BODY, r"Powered by PrestaShop|prestashop|/js/jquery/", 35),
    # OpenCart
    _r("OpenCart", _BODY, r"route=common/home|catalog/view/theme|Powered By OpenCart", 45),
    # Laravel
    _r("Laravel", _COOKIE, r"laravel_session|XSRF-TOKEN", 45),
    _r("Laravel", _HEADER, r"x-powered-by:[^\n]*laravel", 30),
    # Django
    _r("Django", _BODY, r"csrfmiddlewaretoken|__admin_media_prefix__", 45),
    _r("Django", _COOKIE, r"csrftoken|django_session", 30),
    # Spring Boot
    _r("Spring Boot", _HEADER, r"x-application-context", 45),
    _r("Spring Boot", _BODY, r"Whitelabel Error Page|org\.springframework", 30),
    # ASP.NET
    _r("ASP.NET", _HEADER, r"x-aspnet-version:\s*([\d.]+)", 50, 1),
    _r("ASP.NET", _HEADER, r"x-powered-by:[^\n]*asp\.net", 40),
    _r("ASP.NET", _COOKIE, r"ASP\.NET_SessionId|\.ASPXAUTH", 40),
    _r("ASP.NET", _BODY, r"__VIEWSTATE|__EVENTVALIDATION", 40),
    # Next.js
    _r("Next.js", _HEADER, r"x-powered-by:[^\n]*next\.js", 45),
    _r("Next.js", _BODY, r"/_next/static/|__NEXT_DATA__", 45),
    # Nuxt.js
    _r("Nuxt.js", _BODY, r"/_nuxt/|window\.__NUXT__", 45),
)

_GENERATOR_RE = re.compile(
    r"""<meta[^>]+name=['"]generator['"][^>]+content=['"]([^'"]+)['"]""", re.I
)


def extract_generator(body: str) -> str:
    match = _GENERATOR_RE.search(body)
    return match.group(1).strip() if match else ""


@dataclass(frozen=True, slots=True)
class CmsMatch:
    cms: str
    confidence: int
    methods: list[str]
    version: str | None


@dataclass(slots=True)
class _Accumulator:
    confidence: int = 0
    methods: set[str] = field(default_factory=set)
    version: str | None = None


def detect_cms(headers: Mapping[str, str], body: str) -> list[CmsMatch]:
    """Fingerprint the CMS/framework(s) from response headers and homepage markup.

    Returns matches whose accumulated confidence clears the reporting threshold, strongest
    first. Multiple platforms can legitimately match (e.g. a Next.js front end on a
    WordPress back end).
    """
    header_text = "\n".join(f"{key.lower()}: {value}" for key, value in headers.items())
    cookie_text = next((str(v) for k, v in headers.items() if k.lower() == "set-cookie"), "")
    haystacks = {
        _HEADER: header_text,
        _COOKIE: cookie_text,
        _GENERATOR: extract_generator(body),
        _BODY: body[:_MAX_BODY_SCAN],
    }

    scores: dict[str, _Accumulator] = {}
    for rule in _RULES:
        match = rule.pattern.search(haystacks[rule.method])
        if not match:
            continue
        entry = scores.setdefault(rule.cms, _Accumulator())
        entry.confidence += rule.weight
        entry.methods.add(rule.method)
        if rule.version_group is not None and entry.version is None:
            captured = match.group(rule.version_group)
            if captured:
                entry.version = captured.strip()

    matches = [
        CmsMatch(
            cms=cms,
            confidence=min(100, entry.confidence),
            methods=sorted(entry.methods),
            version=entry.version,
        )
        for cms, entry in scores.items()
        if entry.confidence >= _MIN_CONFIDENCE
    ]
    matches.sort(key=lambda m: (-m.confidence, m.cms))
    return matches
