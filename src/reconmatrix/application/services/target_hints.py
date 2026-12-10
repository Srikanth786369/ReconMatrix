"""Advisory checks on a syntactically valid target — catch likely typos before a scan
starts without blocking legitimate lab/internal names.

Uses tldextract's *bundled* Public Suffix List snapshot only (``suffix_list_urls=()``), so a
check never touches the network.
"""

from __future__ import annotations

from functools import lru_cache

import tldextract


@lru_cache(maxsize=1)
def _extractor() -> tldextract.TLDExtract:
    return tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def registrable_domain(host: str) -> str | None:
    """The registrable domain (eTLD+1) for ``host`` — e.g. ``account.t-mobile.com`` ->
    ``t-mobile.com``, ``foo.bar.co.uk`` -> ``bar.co.uk``. Returns ``None`` for an IP
    literal, a bare public suffix, or anything without a registrable domain.

    Used so registration lookups (whois / RDAP) query the registrable domain rather than
    an arbitrary subdomain — registries only answer for the former, so querying a
    subdomain like ``account.t-mobile.com`` always comes back empty.
    """
    parts = _extractor()(host.strip().lower().rstrip("."))
    if parts.domain and parts.suffix:
        return f"{parts.domain}.{parts.suffix}"
    return None


def unknown_suffix_hint(domain: str) -> str | None:
    """A warning when ``domain`` doesn't end in a known public suffix (``instore.co.in1``),
    suggesting the nearest valid form when trimming trailing characters yields one
    (``instore.co.in``). ``None`` when the suffix is known."""
    extract = _extractor()
    if extract(domain).suffix:
        return None
    labels = domain.split(".")
    tld = labels[-1]
    suggestion = None
    for cut in range(1, len(tld)):
        candidate = ".".join([*labels[:-1], tld[:-cut]])
        parts = extract(candidate)
        if parts.suffix and parts.domain:
            suggestion = candidate
            break
    hint = f"'{tld}' is not a known public suffix"
    return f"{hint} — did you mean {suggestion}?" if suggestion else hint
