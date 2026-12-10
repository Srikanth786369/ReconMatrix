from __future__ import annotations

import pytest

from reconmatrix.application.services.normalizer import (
    is_valid_hostname,
    normalize_ip,
    normalize_subdomain,
    normalize_url,
    sha1_hash,
)


def test_normalize_url_drops_default_port_and_sorts_query() -> None:
    assert normalize_url("HTTPS://Example.com:443/a/?z=1&a=2#frag") == "https://example.com/a?a=2&z=1"


def test_normalize_url_collapses_double_slashes() -> None:
    assert normalize_url("https://example.com//a///b") == "https://example.com/a/b"
    # collapsed then trailing-slash-stripped
    assert normalize_url("https://example.com//a//b//") == "https://example.com/a/b"
    # the scheme's :// is untouched, and root path stays "/"
    assert normalize_url("https://example.com//") == "https://example.com/"


def test_double_slash_variants_normalize_to_same_key() -> None:
    assert normalize_url("http://example.com/a/b") == normalize_url("http://example.com//a//b")


def test_sha1_hash_is_stable_and_hex() -> None:
    digest = sha1_hash("https://example.com/a")
    assert digest == sha1_hash("https://example.com/a")
    assert len(digest) == 40
    assert digest != sha1_hash("https://example.com/b")


def test_normalize_url_keeps_nondefault_port() -> None:
    assert normalize_url("http://example.com:8080/x") == "http://example.com:8080/x"


def test_normalize_url_strips_trailing_slash_on_nonroot_path() -> None:
    assert normalize_url("http://example.com/path/") == "http://example.com/path"
    assert normalize_url("http://example.com/") == "http://example.com/"


def test_normalize_url_rejects_non_http_schemes() -> None:
    # URL-collection tools (gau/waybackurls/waymore/katana) pull from archives that
    # also contain ftp://, mailto:, javascript: links — these aren't part of this
    # tool's HTTP attack surface and must be rejected here, not deeper in URL().
    with pytest.raises(ValueError, match="unsupported URL scheme"):
        normalize_url("ftp://example.com/file")
    with pytest.raises(ValueError, match="unsupported URL scheme"):
        normalize_url("mailto:admin@example.com")


def test_normalize_subdomain_strips_and_lowercases() -> None:
    assert normalize_subdomain("  WWW.Example.COM.  ") == "www.example.com"


def test_normalize_ip_canonicalizes() -> None:
    assert normalize_ip(" 10.0.0.1 ") == "10.0.0.1"


def test_is_valid_hostname_accepts_well_formed_names() -> None:
    assert is_valid_hostname("www.example.com")
    assert is_valid_hostname("a.b.c.example.co.uk")


def test_is_valid_hostname_rejects_garbage() -> None:
    assert not is_valid_hostname("subjectname@example.com")
    assert not is_valid_hostname("")
    assert not is_valid_hostname("no-dots")
    assert not is_valid_hostname("-leadinghyphen.example.com")
