"""httpx URL-probe plugin: JSON parsing, duration/hash helpers, DB backfill, and the
report aggregates it unlocks (status/response-time/server/redirect charts).
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from reconmatrix.application.plugins.result import RawOutput
from reconmatrix.core.domain.target import Target
from reconmatrix.core.domain.url import URL
from reconmatrix.infrastructure.config.settings import Settings
from reconmatrix.infrastructure.persistence.db import create_session_factory
from reconmatrix.infrastructure.persistence.repositories.bundle import RepositoryBundle
from reconmatrix.plugins.http.httpx_url_probe import (
    HttpxUrlProbePlugin,
    UrlProbeResult,
    _extract_content_hash,
    _parse_time_ms,
)
from reconmatrix.reporting import aggregations as agg

_LINE = (
    '{"input":"https://example.com/a","url":"https://example.com/a","status_code":200,'
    '"title":"Home","content_length":1234,"content_type":"text/html","tech":["PHP","nginx"],'
    '"webserver":"nginx","location":"https://example.com/b","time":"154.2ms",'
    '"favicon":-123456,"hash":{"body_sha256":"deadbeef"}}\n'
)


def test_parse_maps_all_httpx_fields(tmp_path: Path) -> None:
    log = tmp_path / "probe.log"
    log.write_text(_LINE)
    raw = RawOutput("httpx-url-probe", log, exit_code=0, duration_seconds=0.1, line_count=1)
    results = list(HttpxUrlProbePlugin().parse(raw))
    assert len(results) == 1
    r = results[0]
    assert r.input_url == "https://example.com/a"
    assert r.status_code == 200
    assert r.title == "Home"
    assert r.content_length == 1234
    assert r.content_type == "text/html"
    assert r.server == "nginx"
    assert r.redirect_location == "https://example.com/b"
    assert r.response_time_ms == 154.2
    assert r.favicon_hash == "-123456"
    assert r.content_hash == "deadbeef"
    assert r.technologies == ["PHP", "nginx"]


def test_parse_time_ms_units() -> None:
    assert _parse_time_ms("154.2ms") == 154.2
    assert _parse_time_ms("1.5s") == 1500.0
    assert _parse_time_ms("900µs") == 0.9
    assert _parse_time_ms(None) is None
    assert _parse_time_ms("garbage") is None


def test_extract_content_hash_variants() -> None:
    assert _extract_content_hash({"body_sha256": "abc"}) == "abc"
    assert _extract_content_hash("xyz") == "xyz"
    assert _extract_content_hash(None) is None
    assert _extract_content_hash({}) is None


def test_validate_keeps_partial_on_timeout(tmp_path: Path) -> None:
    log = tmp_path / "probe.log"
    log.write_text(_LINE)
    plugin = HttpxUrlProbePlugin()
    timed_out = RawOutput(
        "httpx-url-probe", log, exit_code=-1, duration_seconds=1.0, line_count=1, timed_out=True
    )
    assert plugin.validate(timed_out) is True
    empty = RawOutput(
        "httpx-url-probe", tmp_path / "e.log", exit_code=-1, duration_seconds=1.0,
        line_count=0, timed_out=True,
    )
    assert plugin.validate(empty) is False


def test_report_backfills_url_metadata_without_changing_provenance(tmp_path: Path) -> None:
    session = create_session_factory(tmp_path / "t.db")()
    repos = RepositoryBundle.create(session, "s")
    repos.scan.create("s", Target.from_string("example.com"))
    repos.commit()
    repos.urls.upsert(URL.from_raw("https://example.com/a", "https://example.com/a", "gau"))
    repos.commit()

    ctx = SimpleNamespace(repos=repos, config=Settings())
    result = UrlProbeResult(
        input_url="https://example.com/a",
        status_code=200,
        title="Home",
        server="nginx",
        response_time_ms=123.0,
        technologies=["PHP"],
    )
    assert HttpxUrlProbePlugin().report([result], ctx) == 1

    stored = repos.urls.list_all()
    assert len(stored) == 1  # updated the existing row, didn't create a new one
    url = stored[0]
    assert url.status_code == 200
    assert url.title == "Home"
    assert url.server == "nginx"
    assert url.response_time_ms == 123.0
    assert url.is_alive is True
    assert url.technologies == ["PHP"]
    assert url.source_plugins == {"gau"}  # probe is not a discovery source


def test_response_time_distribution_buckets() -> None:
    urls = [
        {"response_time_ms": 50},
        {"response_time_ms": 250},
        {"response_time_ms": 4000},
        {"response_time_ms": None},
    ]
    dist = {row["label"]: row["count"] for row in agg.response_time_distribution(urls)}
    assert dist == {"<100ms": 1, "100-500ms": 1, ">3s": 1}


def test_redirect_stats_counts_probed_only() -> None:
    urls = [
        {"status_code": 301, "redirect_location": "https://x/b"},
        {"status_code": 200, "redirect_location": None},
        {"status_code": None},  # unprobed, excluded
    ]
    stats = agg.redirect_stats(urls)
    assert stats == {"total_probed": 2, "redirected": 1, "not_redirected": 1}


def test_top_servers() -> None:
    urls = [{"server": "nginx"}, {"server": "nginx"}, {"server": "Apache"}, {"server": None}]
    top = agg.top_servers(urls)
    assert top[0] == {"label": "nginx", "count": 2}
