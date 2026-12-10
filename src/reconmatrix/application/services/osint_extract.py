"""OSINT extraction — pull employee/organization signals out of page text.

Pure and dependency-free (unit-testable without a network): given a blob of HTML/text it
extracts emails, social profiles (LinkedIn/GitHub/GitLab/Twitter), phone numbers, and
company names, and can correlate them into best-effort "people". The plugin does the
fetching and feeds page bodies here. Recon only — publicly published contact information.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}\b")
_LINKEDIN_RE = re.compile(
    r"(?:https?://)?(?:[a-z]{2,3}\.)?linkedin\.com/(?:in|company|pub)/([A-Za-z0-9%\-_.]+)", re.I
)
_GITHUB_RE = re.compile(
    r"(?:https?://)?github\.com/([A-Za-z0-9\-]{1,39})(?:/([A-Za-z0-9._\-]+))?", re.I
)
_GITLAB_RE = re.compile(r"(?:https?://)?gitlab\.com/([A-Za-z0-9\-_.]{2,})", re.I)
_TWITTER_RE = re.compile(r"(?:https?://)?(?:twitter\.com|x\.com)/([A-Za-z0-9_]{1,15})", re.I)
_PHONE_RE = re.compile(r"(?:tel:|\bphone[:\s]|\bcall[:\s])\s*(\+?[\d][\d\s().\-]{6,17}\d)", re.I)
_INTL_PHONE_RE = re.compile(r"\+\d{1,3}[\s.\-]?\(?\d{2,4}\)?[\s.\-]?\d{3,4}[\s.\-]?\d{3,4}")
_COMPANY_RE = re.compile(
    r"(?:©|&copy;|copyright)\s*(?:\d{4}(?:\s*[-–]\s*\d{4})?\s*)?([A-Z][A-Za-z0-9 .,&'\-]{2,40})"
)

# Emails/handles that are almost always library/vendor noise, not the target's people.
# The token may sit anywhere in the host — ``851b...@o36448.ingest.us.sentry.io`` is a
# Sentry DSN, not a person — so each token is matched as a domain label (after ``@`` or a
# dot), not only immediately after the ``@``.
_EMAIL_NOISE = re.compile(
    r"(?:@|\.)(?:example|sentry|sentry-next|wixpress|cloudflare|godaddy|w3|schema|"
    r"googleapis|gstatic|jquery|bootstrapcdn|fontawesome|amazonaws|cloudfront|"
    r"akamai|akamaihd|azureedge|fbcdn|licdn|intercomcdn|segment|doubleclick|"
    r"google-analytics|googletagmanager|ingest)\.",
    re.I,
)
_EMAIL_LOCAL_NOISE = frozenset({"email", "user", "name", "you", "your-email", "someone", "info@x"})
# GitHub/Twitter paths that are site features, not accounts.
_GITHUB_RESERVED = frozenset(
    {"features", "about", "login", "join", "marketplace", "sponsors", "topics",
     "pricing", "enterprise", "team", "customer-stories", "readme", "explore", "apps"}
)
_TWITTER_RESERVED = frozenset(
    {"intent", "share", "home", "hashtag", "search", "i", "compose", "login", "privacy"}
)


@dataclass(frozen=True, slots=True)
class OsintMatch:
    kind: str  # email | linkedin | github | gitlab | twitter | phone | company
    value: str
    handle: str | None = None


def _norm_phone(raw: str) -> str:
    digits = re.sub(r"[^\d+]", "", raw)
    return digits


def _email_in_scope(domain: str, email_domains: frozenset[str]) -> bool:
    """True if ``domain`` is one of the target registrable domains or a subdomain of one."""
    domain = domain.lower().rstrip(".")
    return any(domain == d or domain.endswith("." + d) for d in email_domains)


def extract_osint(
    text: str, email_domains: frozenset[str] | None = None
) -> list[OsintMatch]:
    """Extract deduplicated OSINT matches from a blob of page text/HTML.

    When ``email_domains`` is given, only emails on those registrable domains (or their
    subdomains) are kept — an email-OSINT pass over a target's own pages wants the
    organization's addresses, not third-party contacts quoted on the page
    (``ciaran@intercom.com``) or vendor/telemetry addresses. Social profiles, phones and
    company names are unaffected (they carry no domain to scope by).
    """
    matches: list[OsintMatch] = []
    seen: set[tuple[str, str]] = set()

    def add(kind: str, value: str, handle: str | None = None) -> None:
        value = value.strip()
        key = (kind, value.lower())
        if not value or key in seen:
            return
        seen.add(key)
        matches.append(OsintMatch(kind=kind, value=value, handle=handle))

    for email in _EMAIL_RE.findall(text):
        local, _, domain = email.partition("@")
        local = local.lower()
        if _EMAIL_NOISE.search(email) or local in _EMAIL_LOCAL_NOISE or email.lower().endswith(
            (".png", ".jpg", ".gif", ".svg", ".webp")
        ):
            continue
        if email_domains is not None and not _email_in_scope(domain, email_domains):
            continue
        add("email", email, local)

    for handle in _LINKEDIN_RE.findall(text):
        add("linkedin", f"https://linkedin.com/in/{handle}", handle.lower())
    for user, _repo in _GITHUB_RE.findall(text):
        if user.lower() in _GITHUB_RESERVED:
            continue
        add("github", f"https://github.com/{user}", user.lower())
    for handle in _GITLAB_RE.findall(text):
        add("gitlab", f"https://gitlab.com/{handle}", handle.lower())
    for handle in _TWITTER_RE.findall(text):
        if handle.lower() in _TWITTER_RESERVED:
            continue
        add("twitter", f"https://twitter.com/{handle}", handle.lower())

    for raw in _PHONE_RE.findall(text):
        add("phone", _norm_phone(raw))
    for raw in _INTL_PHONE_RE.findall(text):
        add("phone", _norm_phone(raw))

    for company in _COMPANY_RE.findall(text):
        add("company", company.strip().rstrip(".,"))

    return matches


def _identity_key(handle: str | None) -> str | None:
    """Reduce an email local-part or social handle to a comparable identity key
    (``john.doe`` / ``john-doe`` / ``johndoe`` all collapse to ``johndoe``)."""
    if not handle:
        return None
    key = re.sub(r"[^a-z0-9]", "", handle.lower())
    return key or None


_SOCIAL_KINDS = ("linkedin", "github", "gitlab", "twitter")


def correlate_people(matches: list[dict[str, object]]) -> list[dict[str, object]]:
    """Group emails + social profiles that appear to belong to the same person, keyed by a
    normalized handle. Generic/company handles that don't correlate are still listed."""
    people: dict[str, dict[str, object]] = {}
    for match in matches:
        kind = str(match.get("kind"))
        if kind not in ("email", *_SOCIAL_KINDS):
            continue
        key = _identity_key(str(match.get("handle") or ""))
        if not key:
            continue
        person = people.setdefault(
            key, {"identity": key, "emails": [], "profiles": []}
        )
        if kind == "email":
            emails = person["emails"]
            assert isinstance(emails, list)
            if match["value"] not in emails:
                emails.append(match["value"])
        else:
            profiles = person["profiles"]
            assert isinstance(profiles, list)
            profiles.append({"type": kind, "url": match["value"]})
    # only surface identities with at least one email OR two corroborating signals
    result = [
        p
        for p in people.values()
        if (isinstance(p["emails"], list) and p["emails"])
        or (isinstance(p["profiles"], list) and len(p["profiles"]) >= 2)
    ]
    result.sort(key=lambda p: str(p["identity"]))
    return result
