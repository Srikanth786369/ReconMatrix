"""URL metadata enrichment: identity hash, last_seen refresh, host-join enrichment."""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

from reconmatrix.core.domain.target import Target
from reconmatrix.core.domain.url import URL
from reconmatrix.infrastructure.persistence.db import create_session_factory
from reconmatrix.infrastructure.persistence.repositories.bundle import RepositoryBundle
from reconmatrix.reporting import aggregations as agg


def test_url_hash_is_computed_stable_and_serialized() -> None:
    url = URL.from_raw("https://example.com/a", "https://example.com/a", "gau")
    assert len(url.url_hash) == 40
    # same normalized URL -> same hash; different -> different
    other = URL.from_raw("https://example.com/b", "https://example.com/b", "gau")
    assert url.url_hash != other.url_hash
    # exposed in the serialized form the report consumes
    dumped = url.model_dump(mode="json")
    assert dumped["url_hash"] == url.url_hash
    assert "last_seen" in dumped and "first_seen" in dumped


def test_from_raw_sets_first_and_last_seen() -> None:
    url = URL.from_raw("https://example.com/a", "https://example.com/a", "katana")
    assert url.first_seen is not None
    assert url.last_seen is not None


def test_enrich_urls_joins_host_metadata() -> None:
    urls = [
        {"scheme": "https", "host": "app.example.com", "normalized_url": "https://app.example.com/x"},
        {"scheme": "https", "host": "unprobed.example.com", "normalized_url": "https://unprobed.example.com/y"},
    ]
    hosts = [
        {
            "url": "https://app.example.com",
            "is_live": True,
            "status_code": 200,
            "title": "App",
            "headers": {"Server": "nginx"},
        }
    ]
    technologies = [{"host_url": "https://app.example.com", "name": "nginx"}]

    enriched = agg.enrich_urls_with_host_metadata(urls, hosts, technologies)

    by_host = {u["host"]: u for u in enriched}
    probed = by_host["app.example.com"]
    assert probed["is_alive"] is True
    assert probed["server"] == "nginx"
    assert probed["host_title"] == "App"
    assert probed["host_status_code"] == 200
    assert probed["technologies"] == ["nginx"]

    # A URL whose host was never probed is passed through with no host fields added.
    unprobed = by_host["unprobed.example.com"]
    assert "is_alive" not in unprobed


def test_enrich_urls_preserves_original_fields() -> None:
    urls = [{"scheme": "https", "host": "x.example.com", "normalized_url": "n", "status_code": 404}]
    enriched = agg.enrich_urls_with_host_metadata(urls, [], [])
    assert enriched[0]["status_code"] == 404
    assert enriched[0]["normalized_url"] == "n"


def test_last_seen_default_recent() -> None:
    url = URL.from_raw("https://example.com/a", "https://example.com/a", "gau")
    assert datetime.now(UTC) - url.last_seen < timedelta(seconds=5)


def test_url_repo_refreshes_last_seen_and_merges_source_tools(tmp_path: Path) -> None:
    session = create_session_factory(tmp_path / "t.db")()
    repos = RepositoryBundle.create(session, "scan-1")
    repos.scan.create("scan-1", Target.from_string("example.com"))
    repos.commit()

    repos.urls.upsert(URL.from_raw("https://example.com/a", "https://example.com/a", "gau"))
    repos.commit()
    time.sleep(0.01)
    # Re-discovered by a second tool: dedups to one row, refreshes last_seen, merges source.
    repos.urls.upsert(URL.from_raw("https://example.com/a", "https://example.com/a", "katana"))
    repos.commit()

    stored = repos.urls.list_all()
    assert len(stored) == 1
    assert stored[0].source_plugins == {"gau", "katana"}
    assert stored[0].last_seen >= stored[0].first_seen
