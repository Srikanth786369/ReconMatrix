"""Screenshot OCR (stage SCREENSHOT_OCR).

Runs tesseract over each captured screenshot and turns the recognized text into structured
intelligence (emails / versions / frameworks / login-admin-error indicators / internal
hostnames), stored back on the screenshot record so it shows in the report. Security-
relevant indicators (a login form, an admin console, a stack trace, a default server page)
are also raised as findings.

Requires the ``tesseract`` binary — when it is absent the plugin is skipped automatically by
the orchestrator, exactly like the other binary-backed plugins. Local image files only; no
network. Read-only recon.
"""

from __future__ import annotations

import asyncio
import json
import subprocess
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

from reconmatrix.application.plugins.base import Plugin, ScanContext
from reconmatrix.application.plugins.result import Command, RawOutput
from reconmatrix.application.services.screenshot_ocr import extract_from_ocr
from reconmatrix.core.domain.finding import InterestingFinding
from reconmatrix.core.domain.screenshot import Screenshot
from reconmatrix.core.enums import FindingType, PipelineStage

_MAX_CONCURRENT = 4
_OCR_TIMEOUT = 30
_MAX_TEXT_CHARS = 20_000
# OCR indicators that warrant a finding, mapped to the finding type they represent.
_INDICATOR_FINDINGS: dict[str, FindingType] = {
    "login_form": FindingType.LOGIN_PAGE,
    "admin_panel": FindingType.ADMIN_PANEL,
    "error": FindingType.PHPINFO_EXPOSURE,
}


def _run_tesseract(file_path: str) -> str:
    """OCR one image to text via the tesseract binary; empty string on any failure."""
    if not Path(file_path).is_file():
        return ""
    try:
        proc = subprocess.run(  # noqa: S603 — fixed argv, local image path, no shell
            ["tesseract", file_path, "stdout"],
            capture_output=True,
            text=True,
            timeout=_OCR_TIMEOUT,
        )
    except (subprocess.SubprocessError, OSError):
        return ""
    return proc.stdout[:_MAX_TEXT_CHARS] if proc.returncode == 0 else ""


class ScreenshotOcrPlugin(Plugin[dict[str, Any]]):
    name = "screenshot-ocr"
    stage = PipelineStage.SCREENSHOT_OCR
    requires_binary = "tesseract"
    timeout_seconds = 180
    max_retries = 0
    weight = 2

    def prepare(self, ctx: ScanContext) -> Command | None:
        if not ctx.repos.screenshots.list_all():
            return None
        return Command(plugin_name=self.name, argv=[])

    async def run(self, command: Command, ctx: ScanContext) -> RawOutput:
        log_path = ctx.workspace.raw_log_path(self.name)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        semaphore = asyncio.Semaphore(_MAX_CONCURRENT)
        screenshots = ctx.repos.screenshots.list_all()

        async def _one(shot: Screenshot) -> dict[str, Any] | None:
            # Screenshot file paths are stored relative to the workspace root.
            path = str(ctx.workspace.stage_root / shot.file_path)
            async with semaphore:
                text = await asyncio.to_thread(_run_tesseract, path)
            if not text.strip():
                return None
            return {
                "host_url": shot.host_url,
                "file_path": shot.file_path,
                "ocr_text": text,
                "ocr": extract_from_ocr(text),
            }

        results = await asyncio.gather(*(_one(shot) for shot in screenshots))

        line_count = 0
        with log_path.open("w") as out:
            for record in results:
                if record is None:
                    continue
                out.write(json.dumps(record) + "\n")
                line_count += 1
        return RawOutput(
            plugin_name=self.name,
            log_path=log_path,
            exit_code=0,
            duration_seconds=0.0,
            line_count=line_count,
        )

    def parse(self, raw: RawOutput) -> Iterator[dict[str, Any]]:
        if not raw.log_path.exists():
            return
        with raw.log_path.open() as handle:
            for line in handle:
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    record = json.loads(stripped)
                except json.JSONDecodeError:
                    continue
                if record.get("host_url"):
                    yield record

    def report(self, parsed: Iterable[dict[str, Any]], ctx: ScanContext) -> int:
        count = 0
        for record in parsed:
            host_url = str(record["host_url"])
            host_id = ctx.repos.hosts.get_id_by_url(host_url)
            if host_id is None:
                continue
            ocr = record.get("ocr") or {}
            ctx.repos.screenshots.upsert(
                Screenshot(
                    host_url=host_url,
                    file_path=str(record.get("file_path") or ""),
                    status="ocr",
                    ocr_text=str(record.get("ocr_text") or "") or None,
                    ocr=ocr,
                ),
                host_id,
            )
            for indicator in ocr.get("indicators") or []:
                finding_type = _INDICATOR_FINDINGS.get(str(indicator))
                if finding_type is None:
                    continue
                ctx.repos.findings.add(
                    InterestingFinding(
                        finding_type=finding_type,
                        url=host_url,
                        evidence=host_url,
                        note=f"OCR indicator: {indicator}",
                        source_plugin=self.name,
                    )
                )
            count += 1
        return count
