"""Trailing-slash tolerance in host-URL lookup — fixes the WhatWeb ``Items=0`` data loss
where whatweb/wafw00f emit ``https://host/`` but httpx stored ``https://host``.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from reconmatrix.core.domain.host import Host
from reconmatrix.core.domain.target import Target
from reconmatrix.core.domain.technology import Technology
from reconmatrix.infrastructure.persistence.db import create_session_factory
from reconmatrix.infrastructure.persistence.repositories.bundle import RepositoryBundle
from reconmatrix.plugins.tech.whatweb import WhatWebPlugin


def _repos(tmp_path: Path) -> RepositoryBundle:
    repos = RepositoryBundle.create(create_session_factory(tmp_path / "t.db")(), "s")
    repos.scan.create("s", Target.from_string("example.com"))
    repos.commit()
    return repos


def test_get_id_by_url_tolerates_trailing_slash(tmp_path: Path) -> None:
    repos = _repos(tmp_path)
    host_id = repos.hosts.upsert(Host(url="https://example.com", is_live=True))
    repos.commit()
    # exact and trailing-slash forms both resolve to the same host
    assert repos.hosts.get_id_by_url("https://example.com") == host_id
    assert repos.hosts.get_id_by_url("https://example.com/") == host_id


def test_get_id_by_url_tolerates_missing_slash(tmp_path: Path) -> None:
    repos = _repos(tmp_path)
    host_id = repos.hosts.upsert(Host(url="https://example.com/", is_live=True))
    repos.commit()
    assert repos.hosts.get_id_by_url("https://example.com") == host_id


def test_whatweb_report_counts_and_stores_with_slash_mismatch(tmp_path: Path) -> None:
    repos = _repos(tmp_path)
    repos.hosts.upsert(Host(url="https://example.com", is_live=True))  # no trailing slash
    repos.commit()

    ctx = SimpleNamespace(repos=repos)
    techs = [
        Technology(
            host_url="https://example.com/",  # whatweb's slash-normalized target
            name="WordPress",
            category=None,
            version="6.4",
            source_plugin="whatweb",
        )
    ]
    # Previously 0 (host lookup failed, tech dropped); now 1 and actually persisted.
    assert WhatWebPlugin().report(techs, ctx) == 1
    stored = repos.technologies.list_all()
    assert [t.name for t in stored] == ["WordPress"]
