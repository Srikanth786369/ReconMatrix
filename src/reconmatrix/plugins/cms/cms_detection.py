"""CMS/framework detection — fingerprint every live host and (opt-in) enumerate WordPress.

Fingerprint-only and recon-only: it fetches each live host's homepage in-process (stdlib,
no external binary) and recognises the platform from headers/cookies/generator/markup via
:func:`detect_cms`. It never exploits, brute-forces, or authenticates.

WordPress deep enumeration (theme, plugin slugs, version, REST/XML-RPC exposure, login URL)
runs only when the user passes ``--wpscan-enum`` (``settings.cms.wpscan_enum``). Even then
it is pure enumeration over public pages — no vulnerability scan, no user enumeration, no
brute force. The result is attached to the WordPress detection's ``details``.
"""

from __future__ import annotations

import asyncio
import json
import urllib.error
import urllib.request
from collections.abc import Iterable, Iterator

from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.core.domain.cms import CMSDetection
from reconmatrix.core.enums import PipelineStage
from reconmatrix.plugins.cms.fingerprints import detect_cms, extract_generator
from reconmatrix.plugins.cms.wordpress import (
    looks_like_wordpress,
    parse_readme_version,
    parse_wp_assets,
)

_DEFAULT_MAX_HOSTS = 40
_MAX_CONCURRENT = 8
_MAX_BODY_BYTES = 300_000
_FETCH_TIMEOUT = 12
_USER_AGENT = "ReconMatrix-Recon/0.1 (+https://github.com/reconmatrix/reconmatrix-recon)"

# Fetch result: (status, headers, body). status is None on a transport failure.
_FetchResult = tuple[int | None, dict[str, str], str]


def _fetch(url: str, timeout: float) -> _FetchResult:
    request = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            headers = {k: v for k, v in response.headers.items()}
            body = response.read(_MAX_BODY_BYTES).decode("utf-8", errors="replace")
            return response.status, headers, body
    except urllib.error.HTTPError as exc:
        headers = {k: v for k, v in exc.headers.items()} if exc.headers else {}
        body = exc.read(_MAX_BODY_BYTES).decode("utf-8", errors="replace")
        return exc.code, headers, body
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return None, {}, ""


def _enumerate_wordpress(base_url: str, homepage_body: str) -> dict[str, object]:
    """Enumeration-only WordPress probe over public endpoints. Runs in a worker thread."""
    root = base_url.rstrip("/")
    theme, plugins = parse_wp_assets(homepage_body)
    details: dict[str, object] = {"theme": theme, "plugins": plugins}

    rest_status, _, rest_body = _fetch(f"{root}/wp-json/", _FETCH_TIMEOUT)
    details["rest_api"] = rest_status == 200 and "namespaces" in rest_body

    xmlrpc_status, _, xmlrpc_body = _fetch(f"{root}/xmlrpc.php", _FETCH_TIMEOUT)
    details["xmlrpc"] = xmlrpc_status in (200, 405) and "XML-RPC" in xmlrpc_body

    readme_status, _, readme_body = _fetch(f"{root}/readme.html", _FETCH_TIMEOUT)
    details["readme_version"] = (
        parse_readme_version(readme_body) if readme_status == 200 else None
    )

    login_status, _, _ = _fetch(f"{root}/wp-login.php", _FETCH_TIMEOUT)
    details["login_url"] = f"{root}/wp-login.php" if login_status == 200 else None
    return details


class CMSDetectionPlugin(Plugin[CMSDetection]):
    name = "cms-detection"
    stage = PipelineStage.CMS_DETECTION
    requires_binary = None
    timeout_seconds = 300
    max_retries = 0
    weight = 2  # fetches homepage (+ optional WP endpoints) per host

    def skip_reason(self, ctx: ScanContext) -> str:
        return 'no live hosts for CMS detection (httpx detected none)'

    def prepare(self, ctx: ScanContext) -> Command | None:
        if not [h for h in ctx.repos.hosts.list_all() if h.is_live]:
            return None
        return Command(plugin_name=self.name, argv=[])  # in-process work happens in run()

    async def run(self, command: Command, ctx: ScanContext) -> RawOutput:
        max_hosts = ctx.config.cms.max_hosts if ctx.config else _DEFAULT_MAX_HOSTS
        wpscan_enum = ctx.config.cms.wpscan_enum if ctx.config else False
        hosts = [h.url for h in ctx.repos.hosts.list_all() if h.is_live][:max_hosts]
        log_path = ctx.workspace.raw_log_path(self.name)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        semaphore = asyncio.Semaphore(_MAX_CONCURRENT)

        async def _probe(url: str) -> dict[str, object] | None:
            async with semaphore:
                status, headers, body = await asyncio.to_thread(_fetch, url, _FETCH_TIMEOUT)
                if status is None:
                    return None
                record: dict[str, object] = {"url": url, "headers": headers, "body": body}
                if wpscan_enum and looks_like_wordpress(body, extract_generator(body)):
                    record["wp"] = await asyncio.to_thread(_enumerate_wordpress, url, body)
                return record

        results = await asyncio.gather(*(_probe(url) for url in hosts))

        fetched = 0
        with log_path.open("w") as out:
            for record in results:
                if record is None:
                    continue
                out.write(json.dumps(record) + "\n")
                fetched += 1

        exit_code = 1 if hosts and fetched == 0 else 0
        return RawOutput(
            plugin_name=self.name,
            log_path=log_path,
            exit_code=exit_code,
            duration_seconds=0.0,
            line_count=fetched,
        )

    def parse(self, raw: RawOutput) -> Iterator[CMSDetection]:
        if not raw.log_path.exists():
            return
        with raw.log_path.open() as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    continue
                url = record.get("url")
                headers = record.get("headers") or {}
                body = record.get("body") or ""
                if not url:
                    continue
                wp_details = record.get("wp")
                for match in detect_cms(headers, body):
                    details: dict[str, object] = {}
                    if match.cms == "WordPress" and isinstance(wp_details, dict):
                        details = wp_details
                    yield CMSDetection(
                        host_url=str(url),
                        cms_name=match.cms,
                        confidence=match.confidence,
                        detection_methods=match.methods,
                        version=match.version,
                        details=details,
                    )

    def report(self, parsed: Iterable[CMSDetection], ctx: ScanContext) -> int:
        count = 0
        for detection in parsed:
            host_id = ctx.repos.hosts.get_id_by_url(detection.host_url)
            if host_id is None:
                continue
            ctx.repos.cms.upsert(detection, host_id)
            count += 1
        return count
