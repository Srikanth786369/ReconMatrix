"""Target-attribution helpers — the single, shared definition of "does this named asset
plausibly belong to the target?".

A recon tool permutes generic tokens (``assets``, ``api``, ``media``, enumerated subdomain
labels) when hunting for cloud buckets and similar named assets. Those generic names
collide with assets owned by unrelated third parties, so before a probed asset is presented
as *the target's* attack surface it must be attributable to the target — its name must
carry a distinctive token derived from the target's own domains.

Used by the cloud-bucket plugin (which gates which buckets become findings) and the report
layer (which gates the cloud-inventory headline), so both apply exactly the same rule.
"""

from __future__ import annotations

from collections.abc import Iterable


def org_tokens(root_domains: Iterable[str]) -> frozenset[str]:
    """Distinctive name tokens for the target org, from its apex domain labels:
    ``hunter.io`` -> ``{"hunter", "hunterio", "hunter-io"}``. Tokens shorter than three
    characters are dropped as too generic to attribute an asset name by."""
    tokens: set[str] = set()
    for domain in root_domains:
        clean = (domain or "").lower().strip().rstrip(".")
        if not clean:
            continue
        label = clean.split(".")[0]
        tokens.update({label, clean.replace(".", "-"), clean.replace(".", "")})
    return frozenset(t for t in tokens if len(t) >= 3)


def is_attributable(identifier: str, tokens: frozenset[str]) -> bool:
    """True if ``identifier`` contains a distinctive org token — a defensible signal that
    the named asset belongs to the target rather than being a generic name owned by someone
    else. With no tokens, nothing can be attributed, so this returns ``False``."""
    name = (identifier or "").lower()
    return any(token in name for token in tokens)
