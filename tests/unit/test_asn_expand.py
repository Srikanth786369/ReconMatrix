"""Tests for the ASN expansion scope plugin (opt-in, scope-aware)."""

from __future__ import annotations

from reconmatrix.plugins.scope.asn_expand import _is_shared_hosting


def test_cloudflare_is_denied() -> None:
    assert _is_shared_hosting("CLOUDFLARENET")
    assert _is_shared_hosting("Cloudflare, Inc.")


def test_aws_is_denied() -> None:
    assert _is_shared_hosting("AMAZON-02")
    assert _is_shared_hosting("AMAZON-AES")


def test_google_is_denied() -> None:
    assert _is_shared_hosting("GOOGLE-CLOUD-PLATFORM")


def test_genuinely_owned_asn_is_allowed() -> None:
    assert not _is_shared_hosting("ACME CORPORATION")
    assert not _is_shared_hosting("Example University")


def test_none_and_empty_pass_through_as_allowed() -> None:
    # Unknown ASN org still passes deny-list; the plugin's other gates (min_in_scope,
    # scope.allow_asn_expansion) govern whether it's actually expanded.
    assert not _is_shared_hosting(None)
    assert not _is_shared_hosting("")
