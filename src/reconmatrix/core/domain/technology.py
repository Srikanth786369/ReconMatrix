"""Technology/framework/CMS detection domain model."""

from __future__ import annotations

from pydantic import BaseModel


class Technology(BaseModel):
    """A detected technology (framework, CMS, language, library) on a host."""

    host_url: str
    name: str
    category: str | None = None
    version: str | None = None
    source_plugin: str
