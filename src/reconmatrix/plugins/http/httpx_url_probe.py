"""httpx URL probe — actively probes every *collected* URL (gau/waybackurls/waymore/
katana output), not just the live hosts, and backfills per-URL metadata.

This closes the long-standing gap where thousands of URLs were collected but never
probed, so the report's URL status/content-type/response-time charts were empty. It reads
normalized URLs from the repository (never from another plugin), runs one batched httpx
invocation over them, and updates each URL record with:

    status code · title · content-length · content-type · web server · redirect location
    · response time · favicon hash · body sha-256 · detected technologies · liveness

Like amass/katana it keeps partial output on a hard timeout (httpx streams a JSON line per
URL as it goes), so a large URL set that runs out of time still enriches everything probed
so far.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.application.services.url_validation import liveness_is_alive
from reconmatrix.core.domain.url import URL
from reconmatrix.core.enums import PipelineStage

_DEFAULT_MAX_URLS = 5000


@dataclass(slots=True)
class UrlProbeResult:
    """One httpx JSON record, mapped to the URL fields it will backfill."""

    input_url: str
    status_code: int | None = None
    title: str | None = None
    content_length: int | None = None
    content_type: str | None = None
    server: str | None = None
    redirect_location: str | None = None
    response_time_ms: float | None = None
    favicon_hash: str | None = None
    content_hash: str | None = None
    technologies: list[str] = field(default_factory=list)


def _parse_time_ms(value: object) -> float | None:
    """httpx emits response time as a Go duration string (``154.2ms``, ``1.2s``, ``900µs``)."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    try:
        if text.endswith("ms"):
            return float(text[:-2])
        if text.endswith(("µs", "us")):
            return float(text[:-2]) / 1000
        if text.endswith("s"):
            return float(text[:-1]) * 1000
    except ValueError:
        return None
    return None


def _extract_content_hash(value: object) -> str | None:
    """``-hash sha256`` nests the digest under ``hash.body_sha256``; be tolerant of a plain
    string too."""
    if isinstance(value, dict):
        body = value.get("body_sha256") or value.get("body_mmh3")
        return str(body) if body else None
    if isinstance(value, str) and value:
        return value
    return None


class HttpxUrlProbePlugin(Plugin[UrlProbeResult]):
    name = "httpx-url-probe"
    stage = PipelineStage.URL_PROBE
    requires_binary = "httpx"
    timeout_seconds = 600
    max_retries = 0
    weight = 2  # probes potentially thousands of URLs — network heavy

    def skip_reason(self, ctx: ScanContext) -> str:
        return 'no URLs were collected to probe (URL collection found nothing in scope)'

    def prepare(self, ctx: ScanContext) -> Command | None:
        max_urls = ctx.config.url_probe.max_urls if ctx.config else _DEFAULT_MAX_URLS
        targets = [url.normalized_url for url in ctx.repos.urls.list_all()][:max_urls]
        if not targets:
            return None

        favicon = ctx.config.url_probe.favicon if ctx.config else True
        hash_body = ctx.config.url_probe.hash_body if ctx.config else True
        argv = [
            "httpx",
            "-silent",
            "-json",
            "-status-code",
            "-title",
            "-content-length",
            "-content-type",
            "-tech-detect",
            "-web-server",
            "-location",
            "-response-time",
            "-follow-redirects",
            "-no-color",
        ]
        if favicon:
            argv.append("-favicon")
        if hash_body:
            argv += ["-hash", "sha256"]
        return Command(plugin_name=self.name, argv=argv, stdin_data="\n".join(targets) + "\n")

    def validate(self, raw: RawOutput) -> bool:
        if raw.succeeded:
            return True
        # httpx streams one JSON line per probed URL, so a timeout still leaves usable
        # partial results on disk — keep them.
        return raw.timed_out and raw.line_count > 0

    def parse(self, raw: RawOutput) -> Iterator[UrlProbeResult]:
        # Does not gate on raw.succeeded so partial output survives a hard timeout.
        if not raw.log_path.exists():
            return
        with raw.log_path.open() as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                except json.JSONDecodeError:
                    continue
                input_url = data.get("input") or data.get("url")
                if not input_url:
                    continue
                technologies = [str(t) for t in (data.get("tech") or []) if isinstance(t, str)]
                favicon = data.get("favicon")
                yield UrlProbeResult(
                    input_url=str(input_url),
                    status_code=data.get("status_code"),
                    title=data.get("title"),
                    content_length=data.get("content_length"),
                    content_type=data.get("content_type"),
                    server=data.get("webserver"),
                    redirect_location=data.get("location"),
                    response_time_ms=_parse_time_ms(data.get("time")),
                    favicon_hash=str(favicon) if favicon not in (None, "", "-1") else None,
                    content_hash=_extract_content_hash(data.get("hash")),
                    technologies=technologies,
                )

    def report(self, parsed: Iterable[UrlProbeResult], ctx: ScanContext) -> int:
        count = 0
        for result in parsed:
            parts = urlsplit(result.input_url)
            if parts.scheme not in ("http", "https") or not parts.hostname:
                continue
            url = URL(
                raw_url=result.input_url,
                normalized_url=result.input_url,
                scheme=parts.scheme,
                host=parts.hostname,
                path=parts.path or "/",
                status_code=result.status_code,
                content_type=result.content_type,
                content_length=result.content_length,
                title=result.title,
                server=result.server,
                redirect_location=result.redirect_location,
                response_time_ms=result.response_time_ms,
                favicon_hash=result.favicon_hash,
                content_hash=result.content_hash,
                technologies=result.technologies,
                # Honest liveness from the central engine: a probed 404/410/5xx is *not*
                # alive (this used to be hardcoded True, which made every dead archived URL
                # look live and drove the report's false positives).
                is_alive=liveness_is_alive(result.status_code),
                source_plugins=set(),  # a probe, not a discovery source — don't alter provenance
            )
            ctx.repos.urls.upsert(url)
            count += 1
        return count
