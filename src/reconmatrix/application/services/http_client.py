"""A small shared HTTP client for the in-process (non-subprocess) plugins.

Every plugin that fetches over HTTP without shelling out — crt.sh, JS discovery, secret
scanning, cloud-bucket probing, exposure probing, OSINT — went through its own private
``urllib`` helper. This centralizes that into one cached client so:

* the same URL fetched by two plugins in one scan is fetched **once** (the JS bodies the
  js-endpoints and secret-scanner plugins both read are now shared, not double-fetched);
* 429/5xx get consistent, bounded exponential-backoff retries in one place;
* the response cache is process-wide, thread-safe, and bounded (LRU by entry count), so it
  speeds a scan without growing memory unbounded.

Deliberately stdlib ``urllib`` (not the ``httpx`` PyPI package, whose name collides with
the ProjectDiscovery ``httpx`` binary this project also shells out to).
"""

from __future__ import annotations

import ipaddress
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict
from dataclasses import dataclass

# SSRF guard: these in-process probers fetch target-controlled URLs and follow redirects,
# so a hostile target could 302 a probe at the cloud metadata service or a loopback admin
# port on the *operator's* machine. Fetches and redirects to these never-legitimate ranges
# are refused. RFC1918 private ranges are intentionally allowed (internal-scope recon is a
# valid use); the blocked set is loopback, link-local (which covers the 169.254.169.254
# AWS/Azure/GCP metadata endpoint) and the Alibaba Cloud metadata IP.
_BLOCKED_NETWORKS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "127.0.0.0/8", "::1/128",
        "169.254.0.0/16", "fe80::/10",
        "100.100.100.200/32",
    )
)


def _is_blocked_host(host: str) -> bool:
    """True if ``host`` is, or resolves to, a loopback / link-local / metadata address."""
    if not host:
        return True
    try:
        return any(ipaddress.ip_address(host) in net for net in _BLOCKED_NETWORKS)
    except ValueError:
        pass  # a hostname — resolve it
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return False  # unresolvable: urlopen will fail cleanly, not an SSRF risk
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0])
        except ValueError:
            continue
        if any(ip in net for net in _BLOCKED_NETWORKS):
            return True
    return False


class _SSRFGuardRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuses to follow a redirect to a non-HTTP scheme or a blocked address; the 3xx is
    then returned to the caller as-is rather than chased."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        parsed = urllib.parse.urlsplit(newurl)
        if parsed.scheme not in ("http", "https") or _is_blocked_host(parsed.hostname or ""):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_SSRFGuardRedirectHandler())

_DEFAULT_USER_AGENT = "ReconMatrix-Recon/0.1 (+https://github.com/reconmatrix/reconmatrix-recon)"
_DEFAULT_TIMEOUT = 10.0
_DEFAULT_MAX_BYTES = 2_000_000
_MAX_CACHE_ENTRIES = 2048
_RETRYABLE_STATUSES = frozenset({429, 500, 502, 503, 504})
_MAX_BACKOFF_SECONDS = 8.0


@dataclass(slots=True)
class HttpResponse:
    url: str
    status: int
    content_type: str
    headers: dict[str, str]  # lowercased keys
    body: str
    from_cache: bool = False
    cached_bytes: int = 0  # the max_bytes cap this body was fetched under


@dataclass(slots=True)
class _CacheStats:
    hits: int = 0
    misses: int = 0


class _ResponseCache:
    """Thread-safe bounded LRU cache of GET responses keyed by URL."""

    def __init__(self, max_entries: int = _MAX_CACHE_ENTRIES) -> None:
        self._lock = threading.Lock()
        self._entries: OrderedDict[str, HttpResponse] = OrderedDict()
        self._max = max_entries
        self.stats = _CacheStats()

    def get(self, url: str, max_bytes: int) -> HttpResponse | None:
        with self._lock:
            cached = self._entries.get(url)
            # only reuse if the cached body was read under at least as large a cap
            if cached is not None and cached.cached_bytes >= max_bytes:
                self._entries.move_to_end(url)
                self.stats.hits += 1
                return HttpResponse(
                    url=cached.url,
                    status=cached.status,
                    content_type=cached.content_type,
                    headers=dict(cached.headers),
                    body=cached.body,
                    from_cache=True,
                    cached_bytes=cached.cached_bytes,
                )
            self.stats.misses += 1
            return None

    def put(self, response: HttpResponse) -> None:
        with self._lock:
            self._entries[response.url] = response
            self._entries.move_to_end(response.url)
            while len(self._entries) > self._max:
                self._entries.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
            self.stats = _CacheStats()


_CACHE = _ResponseCache()


def clear_cache() -> None:
    """Reset the shared cache (used by tests)."""
    _CACHE.clear()


def cache_stats() -> tuple[int, int]:
    """(hits, misses) since the last clear — for tests/telemetry."""
    return _CACHE.stats.hits, _CACHE.stats.misses


def _do_fetch(url: str, timeout: float, max_bytes: int, user_agent: str) -> HttpResponse | None:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https") or _is_blocked_host(parsed.hostname or ""):
        return None  # SSRF guard: non-HTTP scheme or loopback/link-local/metadata target
    request = urllib.request.Request(url, headers={"User-Agent": user_agent})
    try:
        with _OPENER.open(request, timeout=timeout) as response:  # noqa: S310
            body = response.read(max_bytes).decode("utf-8", errors="replace")
            headers = {k.lower(): v for k, v in response.headers.items()}
            return HttpResponse(
                url=url,
                status=int(response.status),
                content_type=response.headers.get_content_type(),
                headers=headers,
                body=body,
                cached_bytes=max_bytes,
            )
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(max_bytes).decode("utf-8", errors="replace")
        except OSError:
            body = ""
        return HttpResponse(
            url=url,
            status=int(exc.code),
            content_type=exc.headers.get_content_type() if exc.headers else "",
            headers={k.lower(): v for k, v in (exc.headers or {}).items()},
            body=body,
            cached_bytes=max_bytes,
        )
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return None


def fetch(
    url: str,
    *,
    timeout: float = _DEFAULT_TIMEOUT,
    max_bytes: int = _DEFAULT_MAX_BYTES,
    cache: bool = True,
    retries: int = 0,
    user_agent: str = _DEFAULT_USER_AGENT,
) -> HttpResponse | None:
    """Fetch ``url`` (blocking — call via ``asyncio.to_thread``). Returns an
    ``HttpResponse`` for any HTTP status, or ``None`` on a network-level failure.

    Successful, non-transient responses are cached process-wide; 429/5xx are retried with
    bounded exponential backoff up to ``retries`` and never cached.
    """
    if cache:
        hit = _CACHE.get(url, max_bytes)
        if hit is not None:
            return hit

    attempt = 0
    while True:
        response = _do_fetch(url, timeout, max_bytes, user_agent)
        if response is not None and response.status not in _RETRYABLE_STATUSES:
            if cache:
                _CACHE.put(response)
            return response
        if attempt >= retries:
            return response  # None (network error) or a still-failing transient status
        attempt += 1
        time.sleep(min(2.0**attempt, _MAX_BACKOFF_SECONDS))


def fetch_text(
    url: str,
    *,
    timeout: float = _DEFAULT_TIMEOUT,
    max_bytes: int = _DEFAULT_MAX_BYTES,
    cache: bool = True,
    retries: int = 0,
    user_agent: str = _DEFAULT_USER_AGENT,
) -> str | None:
    """Convenience: the body of a successful (2xx/3xx) fetch, else ``None`` — the shape the
    JS/secret/OSINT fetchers want."""
    response = fetch(
        url, timeout=timeout, max_bytes=max_bytes, cache=cache, retries=retries,
        user_agent=user_agent,
    )
    if response is None or response.status >= 400:
        return None
    return response.body
