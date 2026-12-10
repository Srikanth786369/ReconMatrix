"""Cloud-asset domain model — a discovered cloud storage bucket, CDN IP, or origin IP.

Recon-only: existence and read/list exposure are inferred purely from unauthenticated
``GET`` requests. The framework never writes to, uploads to, deletes from, or otherwise
mutates a discovered asset — a public bucket is *reported*, never *touched*.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from reconmatrix.core.enums import CloudProvider

# The kinds of cloud asset the inventory tracks. ``bucket`` = object-storage bucket;
# ``cdn_ip``/``origin_ip`` = an IP classified as CDN-fronted vs. a likely origin.
CloudAssetType = Literal["bucket", "cdn_ip", "origin_ip"]

# How exposed a discovered asset is, inferred from an unauthenticated request. ``public``
# = anonymously listable/readable; ``private`` = exists but access denied; ``unknown`` =
# it exists but the response wasn't conclusive.
CloudExposure = Literal["public", "private", "unknown"]


class CloudAsset(BaseModel):
    """A single discovered cloud asset, deduplicated on ``(provider, asset_type,
    identifier)`` at the persistence layer."""

    provider: CloudProvider
    asset_type: CloudAssetType
    identifier: str  # bucket name or IP address — the dedup key within provider+type
    url: str | None = None
    hostname: str | None = None  # reverse-DNS name for an IP asset ("origin host")
    region: str | None = None
    owner: str | None = None
    exposure: CloudExposure = "unknown"
    permissions: list[str] = Field(default_factory=list)  # e.g. ["list", "read"]
    discovery_method: str = "unknown"  # "name-permutation" | "reverse-dns" | "asn" | ...
    status_code: int | None = None
    source_plugin: str
