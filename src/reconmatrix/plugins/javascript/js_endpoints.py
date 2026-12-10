"""JavaScript discovery + endpoint extraction — the LinkFinder/JSParser equivalent
(stage 9). Fetches the body of every collected ``.js``/``.mjs`` URL and regex-extracts
routes, API calls, and credential-shaped strings.

No external binary: JS bodies are fetched in-process (bounded concurrency, capped body
size) via the stdlib, exactly like the crt.sh plugin fetches over HTTP without shelling
out. Reads its input directly from the URL repository rather than depending on the URL
classifier having already run — sibling stages in the same DAG wave give no ordering
guarantee (see docs/ARCHITECTURE.md section 6).
"""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import Iterable, Iterator

from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.application.services import http_client
from reconmatrix.application.services.ingest_filter import is_meaningful_endpoint
from reconmatrix.application.services.js_ast import AST_COVERED_CATEGORIES, extract_from_ast
from reconmatrix.application.services.js_fingerprint import is_vendor_script
from reconmatrix.application.services.normalizer import normalize_url, sha1_hash
from reconmatrix.application.services.secret_scanner import mask_secret
from reconmatrix.core.domain.finding import InterestingFinding
from reconmatrix.core.domain.javascript_endpoint import JavascriptEndpoint
from reconmatrix.core.enums import FindingType, PipelineStage, Severity

_MAX_JS_FILES = 80
_MAX_CONCURRENT_FETCHES = 10
_MAX_BODY_BYTES = 2_000_000
_FETCH_TIMEOUT_SECONDS = 10
_MAX_GENERIC_MATCHES_PER_FILE = 50

_STATIC_EXTENSIONS = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".css", ".woff", ".woff2", ".ttf")

_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("fetch_call", re.compile(r"""fetch\(\s*['"]([^'"]{1,300})['"]""")),
    (
        "axios_call",
        re.compile(r"""axios(?:\.(?:get|post|put|delete|patch))?\(\s*['"]([^'"]{1,300})['"]"""),
    ),
    ("websocket", re.compile(r"""\bwss?://[a-zA-Z0-9.\-:]+(?:/[^\s'"]{0,200})?""")),
    ("websocket", re.compile(r"""new\s+WebSocket\(\s*['"]([^'"]{1,200})['"]""")),
    ("graphql", re.compile(r"""['"]([^'"]{0,200}/graphql[^'"]{0,100})['"]""", re.I)),
    ("swagger", re.compile(r"""['"]([^'"]{0,200}swagger[^'"]{0,100})['"]""", re.I)),
    ("rest_api", re.compile(r"""['"](/[a-zA-Z0-9_\-/]*/v\d+(?:/[a-zA-Z0-9_\-/{}]*)?)['"]""")),
    ("firebase", re.compile(r"""https?://[a-zA-Z0-9-]+\.firebaseio\.com[^\s'"]*""")),
    (
        "aws_url",
        re.compile(
            r"""https?://[a-zA-Z0-9.\-]+\.s3(?:[.-][a-zA-Z0-9-]+)?\.amazonaws\.com[^\s'"]*"""
        ),
    ),
    ("google_api", re.compile(r"""https?://[a-zA-Z0-9.\-]*googleapis\.com[^\s'"]*""")),
    ("stripe_key", re.compile(r"""\b(?:pk|sk)_(?:live|test)_[0-9a-zA-Z]{16,}\b""")),
    ("jwt", re.compile(r"""\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b""")),
    # Module structure (Phase 13.2 JS intelligence): imports/exports/source maps and
    # referenced sibling files, so the per-file inventory can show them in the drill-down.
    ("import", re.compile(r"""(?:from|import|require)\s*\(?\s*['"]([^'"\s]{1,200})['"]""")),
    (
        "export",
        re.compile(
            r"""export\s+(?:default\s+)?(?:async\s+)?(?:const|let|var|function|class)\s+"""
            r"""([A-Za-z_$][\w$]{0,60})"""
        ),
    ),
    ("source_map", re.compile(r"""sourceMappingURL=([^\s'"*]{1,200})""")),
    ("referenced_file", re.compile(r"""['"]([^'"\s]{1,200}\.(?:js|mjs|json|map))['"]""", re.I)),
    ("internal_endpoint", re.compile(r"""['"](/(?!/)[a-zA-Z0-9_\-./]{1,150})['"]""")),
]

_SECRET_CATEGORIES = {"stripe_key", "jwt", "aws_url", "firebase"}
# Of those, the ones whose matched value IS a credential (the other two are resource URLs).
# Their value is masked before it is stored, so no report, export, or log can carry it.
_CREDENTIAL_CATEGORIES = {"stripe_key", "jwt"}


def _redact(value: str) -> str:
    """Masked form plus a short fingerprint so two different credentials never collapse into
    one row (dedup is on the stored value)."""
    return f"{mask_secret(value)} #{sha1_hash(value)[:8]}"


# Categories capped at the lower per-file match limit (they can match very frequently).
_LIMITED_CATEGORIES = {"internal_endpoint", "referenced_file", "import"}
# Route-shaped categories whose captured value is validated as a real endpoint (rejecting
# minified member access like ``/t.default`` and one-character tokens) before it is kept.
_ROUTE_CATEGORIES = {"fetch_call", "axios_call", "rest_api", "internal_endpoint", "websocket"}


class JsEndpointsPlugin(Plugin[JavascriptEndpoint]):
    name = "js-endpoints"
    stage = PipelineStage.JAVASCRIPT_DISCOVERY
    requires_binary = None
    timeout_seconds = 60
    max_retries = 0

    def skip_reason(self, ctx: ScanContext) -> str:
        return 'no JavaScript files were collected (URL collection found none)'

    def prepare(self, ctx: ScanContext) -> Command | None:
        if not self._js_urls(ctx):
            return None
        return Command(plugin_name=self.name, argv=[])

    def _js_urls(self, ctx: ScanContext) -> list[str]:
        return [
            url.raw_url
            for url in ctx.repos.urls.list_all()
            if url.path.lower().endswith((".js", ".mjs"))
        ][:_MAX_JS_FILES]

    async def run(self, command: Command, ctx: ScanContext) -> RawOutput:
        urls = self._js_urls(ctx)
        combined_log = ctx.workspace.raw_log_path(self.name)
        combined_log.parent.mkdir(parents=True, exist_ok=True)
        semaphore = asyncio.Semaphore(_MAX_CONCURRENT_FETCHES)

        async def _get(url: str) -> tuple[str, str | None]:
            """``(url, body)`` — ``body`` is ``None`` on a transport failure (no HTTP answer
            at all), ``""`` for a definitive non-2xx/3xx answer (answered, nothing to parse),
            and the response text otherwise. The distinction drives the run's exit status."""
            async with semaphore:
                response = await asyncio.to_thread(
                    http_client.fetch,
                    url,
                    timeout=float(_FETCH_TIMEOUT_SECONDS),
                    max_bytes=_MAX_BODY_BYTES,
                )
            if response is None:
                return url, None
            return url, (response.body if response.status < 400 else "")

        results = await asyncio.gather(*(_get(url) for url in urls))

        answered = 0
        line_count = 0
        with combined_log.open("w") as out:
            for url, body in results:
                if body is None:
                    continue  # transport failure — no answer, not a parseable body
                answered += 1
                if body:
                    out.write(json.dumps({"url": url, "body": body}) + "\n")
                    line_count += 1

        # Honest status: fail only on a true transport outage — every JS URL failed to
        # answer at all. A dead URL that returns 4xx (common for historical URLs harvested
        # from wayback/gau) is a definitive answer, not a retryable failure, so it must not
        # mark the run FAILED. A partial fetch is a success — those bodies are real data.
        exit_code = 1 if urls and answered == 0 else 0
        return RawOutput(
            plugin_name=self.name,
            log_path=combined_log,
            exit_code=exit_code,
            duration_seconds=0.0,
            line_count=line_count,
        )

    def parse(self, raw: RawOutput) -> Iterator[JavascriptEndpoint]:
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
                url = data.get("url")
                body = data.get("body")
                if not url or not body:
                    continue
                yield from self._extract(url, body)

    def _extract(self, source_url: str, body: str) -> Iterator[JavascriptEndpoint]:
        # Third-party libraries and bundler runtimes are scanned for leaked secrets only —
        # their routes/imports/exports are the library's internals, not the target's API.
        vendor = is_vendor_script(source_url)
        # AST-parse (structural extraction) unless vendor; None => esprima couldn't parse,
        # so the regex path runs in full exactly as before (no regression).
        ast_pairs = None if vendor else extract_from_ast(body)
        seen: set[tuple[str, str]] = set()
        for category, pattern in _PATTERNS:
            is_secret = category in _SECRET_CATEGORIES
            # When AST parsing succeeded, it supersedes the regex for the structural
            # categories it covers (complete literals, no webpack/compiler fragments); regex
            # still handles secrets, source maps, references, and swagger.
            if ast_pairs is not None and category in AST_COVERED_CATEGORIES and not is_secret:
                continue
            if vendor and not is_secret:
                continue
            matches = pattern.finditer(body)
            limit = _MAX_GENERIC_MATCHES_PER_FILE if category in _LIMITED_CATEGORIES else 200
            for i, match in enumerate(matches):
                if i >= limit:
                    break
                value = (match.group(1) if match.groups() else match.group(0)) or ""
                if category in _ROUTE_CATEGORIES:
                    if value.lower().endswith(_STATIC_EXTENSIONS):
                        continue  # a static asset reference is not a route
                    if not is_meaningful_endpoint(value):
                        continue  # minified access / random token / tool noise
                if category in _CREDENTIAL_CATEGORIES:
                    value = _redact(value)
                key = (category, value)
                if key in seen:
                    continue
                seen.add(key)
                yield JavascriptEndpoint(source_url=source_url, endpoint=value, category=category)

        if ast_pairs is not None:
            yield from self._emit_ast(source_url, ast_pairs, seen)

    def _emit_ast(
        self,
        source_url: str,
        pairs: list[tuple[str, str]],
        seen: set[tuple[str, str]],
    ) -> Iterator[JavascriptEndpoint]:
        for category, value in pairs:
            if category in _ROUTE_CATEGORIES:
                if value.lower().endswith(_STATIC_EXTENSIONS):
                    continue
                if not is_meaningful_endpoint(value):
                    continue
            key = (category, value)
            if key in seen:
                continue
            seen.add(key)
            yield JavascriptEndpoint(source_url=source_url, endpoint=value, category=category)

    def report(self, parsed: Iterable[JavascriptEndpoint], ctx: ScanContext) -> int:
        count = 0
        for endpoint in parsed:
            try:
                normalized = normalize_url(endpoint.source_url)
            except ValueError:
                normalized = None
            url_id = ctx.repos.urls.get_id_by_normalized_url(normalized) if normalized else None
            if url_id is not None:
                ctx.repos.js_files.add(url_id)
            ctx.repos.js_endpoints.upsert(endpoint)
            if endpoint.category in _SECRET_CATEGORIES:
                ctx.repos.findings.add(
                    InterestingFinding(
                        finding_type=FindingType.INTERESTING_EXTENSION,
                        url=endpoint.source_url,
                        evidence=endpoint.endpoint,  # already masked for credentials
                        note=f"found in JS body ({endpoint.category}) — unvalidated pattern match",
                        source_plugin=self.name,
                        # A regex match is a candidate, not a validated secret: reported as
                        # an informational observation, never scored. The secret-scanner
                        # plugin owns confidence-scored secret findings.
                        severity=Severity.INFO,
                        confidence=40,
                    )
                )
            count += 1
        return count
