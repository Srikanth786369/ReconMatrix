"""Repository for the ``url`` table and its ``url_category`` M2M association.

Upsert on ``(scan_id, normalized_url)`` is the dedup invariant for gau/waybackurls/
waymore/katana all reporting the same URL — see ``application/services/normalizer.py``
for how ``normalized_url`` is computed.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable

from sqlalchemy.orm import Session

from reconmatrix.core.domain.url import URL
from reconmatrix.core.enums import URLCategory
from reconmatrix.infrastructure.persistence.models import URLCategoryAssociation, URLRecord


class URLRepository:
    def __init__(self, session: Session, scan_id: str) -> None:
        self._session = session
        self._scan_id = scan_id
        self._host_in_scope: Callable[[str], bool] | None = None
        # Hostnames of URLs refused by the scope filter, with counts — scan diagnostics.
        self.rejected_hosts: Counter[str] = Counter()

    def set_scope_filter(self, host_in_scope: Callable[[str], bool]) -> None:
        """Enforce authorized scope at the one place every plugin stores URLs. Archive and
        crawl tools routinely return third-party URLs (CDNs, analytics, links); once stored,
        the URL probe would actively request them. A URL whose host fails ``host_in_scope``
        is never stored, so it can never be probed, crawled, or exported downstream."""
        self._host_in_scope = host_in_scope

    def upsert(self, url: URL) -> int | None:
        """Insert or merge ``url``; returns its row id, or ``None`` when the scope filter
        refused it (out-of-scope or excluded host)."""
        if self._host_in_scope is not None and not self._host_in_scope(url.host):
            self.rejected_hosts[url.host] += 1
            return None
        existing = (
            self._session.query(URLRecord)
            .filter_by(scan_id=self._scan_id, normalized_url=url.normalized_url)
            .one_or_none()
        )
        if existing is None:
            record = URLRecord(
                scan_id=self._scan_id,
                raw_url=url.raw_url,
                normalized_url=url.normalized_url,
                scheme=url.scheme,
                host=url.host,
                path=url.path,
                query_keys_json=sorted(url.query_keys),
                status_code=url.status_code,
                content_type=url.content_type,
                content_length=url.content_length,
                title=url.title,
                server=url.server,
                redirect_location=url.redirect_location,
                response_time_ms=url.response_time_ms,
                favicon_hash=url.favicon_hash,
                content_hash=url.content_hash,
                technologies_json=sorted(set(url.technologies)),
                is_alive=url.is_alive,
                source_plugins_json=sorted(url.source_plugins),
                first_seen=url.first_seen,
                last_seen=url.last_seen,
            )
            self._session.add(record)
            self._session.flush()
            url_id = record.id
        else:
            existing.source_plugins_json = sorted(
                set(existing.source_plugins_json) | url.source_plugins
            )
            existing.status_code = url.status_code or existing.status_code
            existing.content_type = url.content_type or existing.content_type
            existing.content_length = url.content_length or existing.content_length
            # Merge active-probe metadata: only overwrite when the incoming value is set, so
            # a later URL-collection re-report (which carries no probe data) never wipes it.
            existing.title = url.title or existing.title
            existing.server = url.server or existing.server
            existing.redirect_location = url.redirect_location or existing.redirect_location
            if url.response_time_ms is not None:
                existing.response_time_ms = url.response_time_ms
            existing.favicon_hash = url.favicon_hash or existing.favicon_hash
            existing.content_hash = url.content_hash or existing.content_hash
            if url.technologies:
                existing.technologies_json = sorted(
                    set(existing.technologies_json) | set(url.technologies)
                )
            if url.is_alive is not None:
                existing.is_alive = url.is_alive
            # Refresh last_seen on every re-discovery (url.last_seen is the current time);
            # first_seen is left untouched.
            existing.last_seen = url.last_seen
            self._session.flush()
            url_id = existing.id
        if url.categories:
            self.add_categories(url_id, url.categories)
        return url_id

    def add_categories(self, url_id: int, categories: set[URLCategory]) -> None:
        existing_categories = {
            row.category
            for row in self._session.query(URLCategoryAssociation).filter_by(url_id=url_id).all()
        }
        for category in categories:
            if category.value not in existing_categories:
                self._session.add(URLCategoryAssociation(url_id=url_id, category=category.value))

    def get_id_by_normalized_url(self, normalized_url: str) -> int | None:
        record = (
            self._session.query(URLRecord)
            .filter_by(scan_id=self._scan_id, normalized_url=normalized_url)
            .one_or_none()
        )
        return record.id if record else None

    def list_all(self) -> list[URL]:
        records = self._session.query(URLRecord).filter_by(scan_id=self._scan_id).all()
        return [self._to_domain(r) for r in records]

    def list_by_category(self, category: URLCategory) -> list[URL]:
        records = (
            self._session.query(URLRecord)
            .join(URLCategoryAssociation, URLRecord.id == URLCategoryAssociation.url_id)
            .filter(
                URLRecord.scan_id == self._scan_id,
                URLCategoryAssociation.category == category.value,
            )
            .all()
        )
        return [self._to_domain(r) for r in records]

    def _to_domain(self, record: URLRecord) -> URL:
        categories = {
            URLCategory(row.category)
            for row in self._session.query(URLCategoryAssociation).filter_by(url_id=record.id).all()
        }
        return URL(
            raw_url=record.raw_url,
            normalized_url=record.normalized_url,
            scheme=record.scheme,
            host=record.host,
            path=record.path,
            query_keys=set(record.query_keys_json),
            status_code=record.status_code,
            content_type=record.content_type,
            content_length=record.content_length,
            title=record.title,
            server=record.server,
            redirect_location=record.redirect_location,
            response_time_ms=record.response_time_ms,
            favicon_hash=record.favicon_hash,
            content_hash=record.content_hash,
            technologies=list(record.technologies_json),
            is_alive=record.is_alive,
            categories=categories,
            source_plugins=set(record.source_plugins_json),
            first_seen=record.first_seen,
            last_seen=record.last_seen,
        )
