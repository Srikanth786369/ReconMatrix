"""SSRF guard in the shared in-process HTTP client."""

from __future__ import annotations

from reconmatrix.application.services import http_client as hc


def test_blocks_loopback_linklocal_and_metadata_literals() -> None:
    for host in ("127.0.0.1", "127.9.9.9", "::1", "169.254.169.254", "100.100.100.200"):
        assert hc._is_blocked_host(host), host


def test_allows_public_and_private_literals() -> None:
    # Public targets and RFC1918 internal-scope hosts are allowed (internal recon is valid).
    for host in ("8.8.8.8", "1.1.1.1", "10.0.0.5", "192.168.1.10", "172.16.0.1"):
        assert not hc._is_blocked_host(host), host


def test_blocks_empty_host() -> None:
    assert hc._is_blocked_host("")


def test_redirect_handler_refuses_blocked_and_nonhttp_targets() -> None:
    handler = hc._SSRFGuardRedirectHandler()
    # Redirect to the metadata IP is refused (None = not followed).
    assert handler.redirect_request(
        None, None, 302, "Found", {}, "http://169.254.169.254/latest/meta-data/"
    ) is None
    # Redirect to a loopback admin port is refused.
    assert handler.redirect_request(
        None, None, 302, "Found", {}, "http://127.0.0.1:8080/admin"
    ) is None
    # Redirect to a non-HTTP scheme (file:) is refused.
    assert handler.redirect_request(
        None, None, 302, "Found", {}, "file:///etc/passwd"
    ) is None


def test_do_fetch_refuses_blocked_initial_url_without_network() -> None:
    # The initial URL is guarded too — a target host that is the metadata IP never connects.
    assert hc._do_fetch("http://169.254.169.254/", 1.0, 1024, "ua") is None
    assert hc._do_fetch("file:///etc/passwd", 1.0, 1024, "ua") is None
