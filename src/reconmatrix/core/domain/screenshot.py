"""Screenshot domain model. The report references the file path, never embeds image bytes.

``ocr_text``/``ocr`` are populated by the screenshot-OCR plugin (tesseract): the recognized
text and a structured extraction of it (emails, versions, frameworks, login/admin/error
indicators, internal hostnames), so a captured page yields intelligence, not just an image.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class Screenshot(BaseModel):
    host_url: str
    file_path: str
    status: str = "captured"
    ocr_text: str | None = None
    ocr: dict[str, Any] = Field(default_factory=dict)
