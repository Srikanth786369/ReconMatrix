"""LLM-optimized exports for the ``next-stage/`` handoff (docs/ARCHITECTURE.md sections 4
and 14).

Two artifacts, both derived from data the scan already produced (no network, no rescan):

* ``llm_context.md`` — a compact, structured summary of the whole attack surface (target,
  technologies, APIs, auth, cloud, secrets, parameters, GraphQL/WebSockets, top risks,
  recommendations) written for direct ingestion by an LLM triage layer.
* ``llm_js_bundle_0N.js`` — the collected JavaScript bodies concatenated with per-source
  delimiters, chunked so no bundle exceeds 5 MB or 5000 lines, ready to paste into an LLM.

The JS bodies are read back from ``raw/js-endpoints.log`` (the js-endpoints plugin already
persists ``{"url", "body"}`` JSONL there), so this stays a pure export step.
"""

from __future__ import annotations

import json
from collections.abc import Iterator, Sequence
from typing import Any

from reconmatrix.application.services.normalizer import sha1_hash
from reconmatrix.application.services.parameter_classifier import (
    ParamCategory,
    classify_parameters,
)
from reconmatrix.infrastructure.workspace.workspace import Workspace

_MAX_BUNDLE_BYTES = 5_000_000
_MAX_BUNDLE_LINES = 5000
_BLOCK_DELIM = "=========================="
_FILE_MARKER = "========== FILE =========="

# How many rows of each list to surface — enough context, small enough to stay ingestible.
_TOP_URLS = 25
_TOP_APIS = 30
_TOP_RISKS = 20
_TOP_TECH = 20

_PARAM_LABELS: dict[ParamCategory, str] = {
    ParamCategory.SQLI: "SQL-injection candidates",
    ParamCategory.XSS: "XSS candidates",
    ParamCategory.SSRF: "SSRF candidates",
    ParamCategory.LFI: "LFI / path-traversal candidates",
    ParamCategory.COMMAND_INJECTION: "Command-injection candidates",
    ParamCategory.REDIRECT: "Open-redirect candidates",
    ParamCategory.AUTH: "Auth / token parameters",
    ParamCategory.UPLOAD: "Upload parameters",
    ParamCategory.DOWNLOAD: "Download parameters",
    ParamCategory.USER: "User-identity parameters",
}


class LlmExporter:
    """Writes ``llm_context.md`` and ``llm_js_bundle_*.js`` into ``next-stage/``."""

    def __init__(
        self, workspace: Workspace, data: dict[str, Any], dashboard: dict[str, Any]
    ) -> None:
        self._workspace = workspace
        self._data = data
        self._boot = dashboard.get("boot") or {}
        self._sections = dashboard.get("sections") or {}
        self._agg = self._boot.get("aggregates") or {}
        self._stats = self._boot.get("stats") or {}

    def export(self) -> None:
        self._workspace.next_stage_dir.mkdir(parents=True, exist_ok=True)
        self._workspace.next_stage_path("llm_context.md").write_text(self._build_context())
        self._write_js_bundles()

    # -- llm_context.md ----------------------------------------------------------------

    def _build_context(self) -> str:
        parts = [
            self._context_header(),
            self._context_overview(),
            self._context_risks(),
            self._context_recommendations(),
            self._context_technologies(),
            self._context_apis(),
            self._context_auth(),
            self._context_cloud(),
            self._context_secrets(),
            self._context_parameters(),
            self._context_entry_points(),
            self._context_protocols(),
        ]
        return "\n".join(p for p in parts if p).rstrip() + "\n"

    def _context_header(self) -> str:
        scan = (self._boot.get("meta") or {}).get("scan") or {}
        target = scan.get("target") or self._data.get("scan", {}).get("target") or "unknown"
        duration = scan.get("duration_seconds")
        dur = f"{duration:.0f}s" if isinstance(duration, (int, float)) else "n/a"
        return (
            f"# ReconMatrix Recon — LLM Context: {target}\n\n"
            f"Scan `{scan.get('id', 'n/a')}` · status **{scan.get('status', 'n/a')}** · "
            f"duration {dur}\n"
        )

    def _context_overview(self) -> str:
        s = self._stats
        surface = self._agg.get("attack_surface_score") or {}
        recon = self._agg.get("recon_score") or {}
        lines = [
            "## Overview",
            f"- Attack surface: **{surface.get('label', 'n/a')}** "
            f"({surface.get('score', 0)}/100)",
            f"- Recon coverage: **{recon.get('grade', 'n/a')}** ({recon.get('score', 0)}%)",
            f"- Risk posture: **{s.get('risk_posture', 'n/a')}** "
            f"(risk score {s.get('risk_score', 0)}/100)",
            f"- Subdomains {s.get('subdomains', 0)} · Live hosts {s.get('live_hosts', 0)} · "
            f"URLs {s.get('urls', 0)} · Technologies {s.get('technologies', 0)} · "
            f"JS endpoints {s.get('javascript_endpoints', 0)}",
            f"- Findings {s.get('interesting_findings', 0)} "
            f"(critical {s.get('risk_critical', 0)}, high {s.get('risk_high', 0)}, "
            f"medium {s.get('risk_medium', 0)}) · Secrets {s.get('secrets', 0)} · "
            f"Cloud assets {s.get('cloud_assets', 0)} · OSINT {s.get('osint_entries', 0)}",
        ]
        return "\n".join(lines)

    def _context_risks(self) -> str:
        items = (self._agg.get("risk") or {}).get("items") or []
        if not items:
            return ""
        lines = ["## Top Risks"]
        for item in items[:_TOP_RISKS]:
            sev = str(item.get("severity", "")).upper()
            evidence = item.get("url") or item.get("evidence") or ""
            lines.append(f"- [{sev}] {item.get('title', '')} — {evidence}".rstrip(" —"))
        return "\n".join(lines)

    def _context_recommendations(self) -> str:
        recs = self._agg.get("recommendations") or []
        if not recs:
            return ""
        lines = ["## Recommended Next Steps"]
        for rec in recs:
            lines.append(
                f"- **{rec.get('title', '')}** ({rec.get('count', 0)}): {rec.get('detail', '')}"
            )
        return "\n".join(lines)

    def _context_technologies(self) -> str:
        tech = self._agg.get("top_technologies") or []
        cms = self._agg.get("cms") or {}
        if not tech and not cms.get("total"):
            return ""
        lines = ["## Technologies"]
        for row in tech[:_TOP_TECH]:
            lines.append(f"- {row.get('label', '')} ({row.get('count', 0)})")
        platforms = cms.get("platforms") or cms.get("by_platform") or []
        if platforms:
            names = ", ".join(str(p.get("label", p)) for p in platforms)
            lines.append(f"- CMS: {names}")
        return "\n".join(lines)

    def _context_apis(self) -> str:
        inventory = self._sections.get("api_inventory") or []
        if not inventory:
            return ""
        lines = ["## Interesting APIs", "", "| Method | Endpoint | Type | Auth |"]
        lines.append("|---|---|---|---|")
        for row in inventory[:_TOP_APIS]:
            lines.append(
                f"| {row.get('method', '')} | {row.get('endpoint', '')} | "
                f"{row.get('type', '')} | {row.get('auth', '')} |"
            )
        return "\n".join(lines)

    def _context_auth(self) -> str:
        classified = self._classified()
        login = _dedupe(classified.get("login", []) + classified.get("auth", []))
        admin = _dedupe(classified.get("admin", []))
        if not login and not admin:
            return ""
        lines = ["## Authentication & Admin"]
        if login:
            lines.append(f"- Login/auth entry points ({len(login)}): {_sample(login)}")
        if admin:
            lines.append(f"- Admin surfaces ({len(admin)}): {_sample(admin)}")
        return "\n".join(lines)

    def _context_cloud(self) -> str:
        cloud = self._agg.get("cloud") or {}
        inventory = cloud.get("provider_inventory") or []
        buckets = cloud.get("storage_buckets") or []
        if not inventory and not buckets:
            return ""
        lines = ["## Cloud & Storage"]
        for row in inventory:
            lines.append(f"- {row.get('provider', '')}: {row.get('assets', 0)} assets")
        public = [b for b in buckets if str(b.get("exposure", "")).lower() == "public"]
        if public:
            urls = _sample([str(b.get("url") or b.get("name") or "") for b in public])
            lines.append(f"- Public buckets ({len(public)}): {urls}")
        return "\n".join(lines)

    def _context_secrets(self) -> str:
        secrets = self._agg.get("secrets") or {}
        total = secrets.get("total") or 0
        if not total:
            return ""
        lines = [
            "## Secrets",
            f"- Total {total} (critical {secrets.get('critical', 0)})",
        ]
        for row in (secrets.get("by_type") or [])[:12]:
            lines.append(f"- {row.get('label', row)}: {row.get('count', '')}")
        return "\n".join(lines)

    def _context_parameters(self) -> str:
        counts: dict[ParamCategory, int] = {category: 0 for category in ParamCategory}
        for url in self._data.get("urls") or []:
            keys = url.get("query_keys") or []
            if not keys:
                continue
            for category in classify_parameters([str(k) for k in keys]):
                counts[category] += 1
        active = [(cat, n) for cat, n in counts.items() if n]
        if not active:
            return ""
        lines = ["## Parameters (manual-testing candidates)"]
        for category, count in sorted(active, key=lambda kv: -kv[1]):
            lines.append(f"- {_PARAM_LABELS.get(category, category.value)}: {count} URLs")
        return "\n".join(lines)

    def _context_entry_points(self) -> str:
        classified = self._classified()
        upload = _dedupe(classified.get("upload", []))
        download = _dedupe(classified.get("download", []))
        if not upload and not download:
            return ""
        lines = ["## Upload / Download"]
        if upload:
            lines.append(f"- Upload ({len(upload)}): {_sample(upload)}")
        if download:
            lines.append(f"- Download ({len(download)}): {_sample(download)}")
        return "\n".join(lines)

    def _context_protocols(self) -> str:
        classified = self._classified()
        graphql = _dedupe(classified.get("graphql", []))
        websockets = _dedupe(
            e.get("endpoint", "")
            for e in (self._data.get("javascript_endpoints") or [])
            if e.get("category") == "websocket"
        )
        if not graphql and not websockets:
            return ""
        lines = ["## GraphQL & WebSockets"]
        if graphql:
            lines.append(f"- GraphQL ({len(graphql)}): {_sample(graphql)}")
        if websockets:
            lines.append(f"- WebSocket ({len(websockets)}): {_sample(websockets)}")
        return "\n".join(lines)

    def _classified(self) -> dict[str, list[str]]:
        return self._data.get("classified_urls") or {}

    # -- llm_js_bundle_0N.js -----------------------------------------------------------

    def _write_js_bundles(self) -> None:
        # Clear stale bundles from a previous export so a shrunk scan never leaves orphans.
        for stale in self._workspace.next_stage_dir.glob("llm_js_bundle_*.js"):
            stale.unlink()

        index = 1
        buffer: list[str] = []
        buffered_bytes = 0
        buffered_lines = 0

        def flush() -> None:
            nonlocal index, buffer, buffered_bytes, buffered_lines
            if not buffer:
                return
            path = self._workspace.next_stage_path(f"llm_js_bundle_{index:02d}.js")
            path.write_text("".join(buffer))
            # Raw JS bodies can hold live credentials: owner-only, never world-readable.
            path.chmod(0o600)
            index += 1
            buffer = []
            buffered_bytes = 0
            buffered_lines = 0

        seen_bodies: set[str] = set()
        for url, body in self._js_bodies():
            digest = sha1_hash(body)
            if digest in seen_bodies:
                continue  # byte-identical script under another URL (CDN alias): once is enough
            seen_bodies.add(digest)
            for block in _js_blocks(url, body):
                block_bytes = len(block.encode("utf-8", errors="replace"))
                block_lines = block.count("\n")
                over = buffered_bytes + block_bytes > _MAX_BUNDLE_BYTES
                over = over or buffered_lines + block_lines > _MAX_BUNDLE_LINES
                if buffer and over:
                    flush()
                buffer.append(block)
                buffered_bytes += block_bytes
                buffered_lines += block_lines
        flush()

    def _js_bodies(self) -> Iterator[tuple[str, str]]:
        log_path = self._workspace.raw_log_path("js-endpoints")
        if not log_path.exists():
            return
        with log_path.open() as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    continue
                url = record.get("url")
                body = record.get("body")
                if url and body:
                    yield str(url), str(body)


def _js_blocks(url: str, body: str) -> Iterator[str]:
    """Delimited bundle block(s) for one JS file. A file within the bundle caps is a single
    block (unchanged format). A larger one is split — never truncated — into sequential
    parts, each labelled ``part i/n`` with its character offsets, and each small enough to
    fit an empty bundle on both the byte and the line cap (a multi-megabyte single-line
    minified file is split by characters)."""

    def block(text: str, label: str = "") -> str:
        return f"{_FILE_MARKER}\n{url}{label}\n{_BLOCK_DELIM}\n{text}\n{_BLOCK_DELIM}\n"

    whole = block(body)
    if (
        len(whole.encode("utf-8", errors="replace")) <= _MAX_BUNDLE_BYTES
        and whole.count("\n") <= _MAX_BUNDLE_LINES
    ):
        yield whole
        return
    overhead_bytes = len(block("", " (part 9999/9999, chars 0-0)").encode("utf-8")) + 64
    byte_budget = max(1, _MAX_BUNDLE_BYTES - overhead_bytes)
    line_budget = max(1, _MAX_BUNDLE_LINES - 8)
    char_budget = max(1, byte_budget // 4)  # a UTF-8 char is at most 4 bytes

    pieces: list[tuple[int, str]] = []  # (char offset, text)
    current: list[str] = []
    current_bytes = current_lines = 0
    offset = piece_start = 0
    for line in body.splitlines(keepends=True):
        # A line longer than the budget (minified JS) is cut into character slices.
        for i in range(0, len(line), char_budget):
            part = line[i : i + char_budget]
            part_bytes = len(part.encode("utf-8", errors="replace"))
            if current and (
                current_bytes + part_bytes > byte_budget or current_lines + 1 > line_budget
            ):
                pieces.append((piece_start, "".join(current)))
                current, current_bytes, current_lines = [], 0, 0
                piece_start = offset
            current.append(part)
            current_bytes += part_bytes
            current_lines += part.count("\n")
            offset += len(part)
    if current:
        pieces.append((piece_start, "".join(current)))
    total = len(pieces)
    for number, (start, text) in enumerate(pieces, 1):
        yield block(text, f" (part {number}/{total}, chars {start}-{start + len(text)})")


def _dedupe(values: Sequence[Any] | Iterator[Any]) -> list[str]:
    seen: dict[str, None] = {}
    for value in values:
        text = str(value)
        if text:
            seen.setdefault(text, None)
    return sorted(seen)


def _sample(values: Sequence[str], limit: int = _TOP_URLS) -> str:
    ordered = list(values)
    shown = ordered[:limit]
    suffix = f" … (+{len(ordered) - limit} more)" if len(ordered) > limit else ""
    return ", ".join(shown) + suffix
