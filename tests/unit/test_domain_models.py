"""Domain models validate/normalize at construction time — the boundary invariants
data quality depends on."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from reconmatrix.core.domain.host import IPAddress
from reconmatrix.core.domain.port import Port
from reconmatrix.core.domain.subdomain import Subdomain
from reconmatrix.core.domain.target import Target
from reconmatrix.core.domain.url import URL


def test_subdomain_name_is_lowercased_and_dot_stripped() -> None:
    subdomain = Subdomain(name="WWW.Example.com.", source_plugins={"subfinder"})
    assert subdomain.name == "www.example.com"


def test_subdomain_rejects_names_with_spaces() -> None:
    with pytest.raises(ValidationError):
        Subdomain(name="not a hostname")


def test_subdomain_rejects_injection_and_path_chars() -> None:
    # Embedded newline/tab/control chars could smuggle an extra host into a tool's stdin
    # list; slash/backslash are invalid DNS and a latent path risk. All rejected.
    for bad in (
        "evil.com\nattacker.com",
        "evil.com\twhoami",
        "evil.com\rx",
        "../../etc/passwd",
        "a\\b.example.com",
        "host\x00.example.com",
    ):
        with pytest.raises(ValidationError):
            Subdomain(name=bad)


def test_subdomain_still_accepts_wildcards_and_underscores() -> None:
    # Legitimate hostnames must still validate: wildcard SANs and underscore labels.
    assert Subdomain(name="*.example.com").name == "*.example.com"
    assert Subdomain(name="_dmarc.example.com").name == "_dmarc.example.com"


def test_ip_address_computes_is_ipv6() -> None:
    assert IPAddress(address="1.2.3.4").is_ipv6 is False
    assert IPAddress(address="::1").is_ipv6 is True


def test_ip_address_rejects_invalid_address() -> None:
    with pytest.raises(ValidationError):
        IPAddress(address="not-an-ip")


def test_port_rejects_out_of_range_values() -> None:
    with pytest.raises(ValidationError):
        Port(ip_address="1.2.3.4", port_number=0, source_plugin="naabu")
    with pytest.raises(ValidationError):
        Port(ip_address="1.2.3.4", port_number=70000, source_plugin="naabu")


def test_url_from_raw_extracts_query_keys() -> None:
    raw = "https://api.example.com/search?q=1&sort=asc"
    url = URL.from_raw(raw, raw, "gau")
    assert url.host == "api.example.com"
    assert url.path == "/search"
    assert url.query_keys == {"q", "sort"}


def test_target_from_string_wildcard_prefix_controls_subdomain_enum() -> None:
    """The '*.' prefix controls subdomain scope: a bare domain is apex-only (no subdomain
    enumeration), '*.example.com' authorizes enumerating its subdomains."""
    bare = Target.from_string("example.com")
    wildcard = Target.from_string("*.example.com")
    assert bare.scope.wildcard_domains == set()  # apex only — subdomain enum skipped
    assert wildcard.scope.wildcard_domains == {"example.com"}
    assert bare.scope.root_domains == wildcard.scope.root_domains == ["example.com"]
