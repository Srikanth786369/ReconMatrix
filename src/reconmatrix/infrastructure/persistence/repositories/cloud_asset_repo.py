"""Repository for the ``cloud_asset`` table — discovered cloud storage buckets, CDN IPs,
and origin IPs, deduplicated on ``(provider, asset_type, identifier)``.

Re-discovery merges rather than duplicates: the strongest exposure wins (``public`` >
``private`` > ``unknown``), permissions are unioned, and missing region/owner/url are
backfilled — so two sources describing the same bucket produce one enriched row.
"""

from __future__ import annotations

from sqlalchemy.orm import Session

from reconmatrix.core.domain.cloud_asset import CloudAsset, CloudAssetType, CloudExposure
from reconmatrix.core.enums import CloudProvider
from reconmatrix.infrastructure.persistence.models import CloudAssetRecord

# Higher rank = more exposed. Used to decide which exposure wins when the same asset is
# reported twice (a public read beats a private/denied read).
_EXPOSURE_RANK: dict[str, int] = {"unknown": 0, "private": 1, "public": 2}


class CloudAssetRepository:
    def __init__(self, session: Session, scan_id: str) -> None:
        self._session = session
        self._scan_id = scan_id

    def upsert(self, asset: CloudAsset) -> int:
        existing = (
            self._session.query(CloudAssetRecord)
            .filter_by(
                scan_id=self._scan_id,
                provider=asset.provider.value,
                asset_type=asset.asset_type,
                identifier=asset.identifier,
            )
            .one_or_none()
        )
        if existing is None:
            record = CloudAssetRecord(
                scan_id=self._scan_id,
                provider=asset.provider.value,
                asset_type=asset.asset_type,
                identifier=asset.identifier,
                url=asset.url,
                hostname=asset.hostname,
                region=asset.region,
                owner=asset.owner,
                exposure=asset.exposure,
                permissions_json=sorted(set(asset.permissions)),
                discovery_method=asset.discovery_method,
                status_code=asset.status_code,
                source_plugin=asset.source_plugin,
            )
            self._session.add(record)
            self._session.flush()
            return record.id

        if _EXPOSURE_RANK.get(asset.exposure, 0) > _EXPOSURE_RANK.get(existing.exposure, 0):
            existing.exposure = asset.exposure
            existing.status_code = asset.status_code or existing.status_code
        existing.permissions_json = sorted(set(existing.permissions_json) | set(asset.permissions))
        existing.url = existing.url or asset.url
        existing.hostname = existing.hostname or asset.hostname
        existing.region = existing.region or asset.region
        existing.owner = existing.owner or asset.owner
        self._session.flush()
        return existing.id

    def list_all(self) -> list[CloudAsset]:
        records = self._session.query(CloudAssetRecord).filter_by(scan_id=self._scan_id).all()
        return [_to_domain(r) for r in records]


def _to_domain(record: CloudAssetRecord) -> CloudAsset:
    # asset_type/exposure are stored as free text but only ever written from the typed
    # domain model, so narrowing back to the Literal types here is sound.
    asset_type: CloudAssetType = record.asset_type  # type: ignore[assignment]
    exposure: CloudExposure = record.exposure  # type: ignore[assignment]
    return CloudAsset(
        provider=CloudProvider(record.provider),
        asset_type=asset_type,
        identifier=record.identifier,
        url=record.url,
        hostname=record.hostname,
        region=record.region,
        owner=record.owner,
        exposure=exposure,
        permissions=list(record.permissions_json),
        discovery_method=record.discovery_method,
        status_code=record.status_code,
        source_plugin=record.source_plugin,
    )
