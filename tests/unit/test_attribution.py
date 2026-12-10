"""Tests for the shared target-attribution helpers."""

from __future__ import annotations

from reconmatrix.application.services.attribution import is_attributable, org_tokens


def test_org_tokens_from_apex_labels() -> None:
    assert org_tokens(["nuuvem.com"]) == frozenset({"nuuvem", "nuuvem-com", "nuuvemcom"})


def test_org_tokens_drops_short_and_blank() -> None:
    # "io" is < 3 chars and dropped; blank/None entries are ignored.
    tokens = org_tokens(["ab.io", "", "  "])
    assert "ab" not in tokens  # 2-char apex label dropped
    assert "abio" in tokens and "ab-io" in tokens


def test_is_attributable_matches_distinctive_token() -> None:
    tokens = org_tokens(["nuuvem.com"])
    assert is_attributable("nuuvem", tokens)
    assert is_attributable("nuuvem-prod-backups", tokens)
    assert is_attributable("prod-nuuvem", tokens)


def test_is_attributable_rejects_generic_collisions() -> None:
    tokens = org_tokens(["nuuvem.com"])
    # Generic names derived from subdomain labels collide with strangers' buckets.
    for generic in ("assets", "analytics", "games", "media", "gift", "argentina"):
        assert not is_attributable(generic, tokens)


def test_is_attributable_false_with_no_tokens() -> None:
    assert not is_attributable("anything", frozenset())
