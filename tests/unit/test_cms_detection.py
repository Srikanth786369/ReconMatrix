"""CMS detection: fingerprint rules, WordPress enumeration helpers, plugin parse, repo,
and report aggregation. Fingerprint-only — no network in these tests.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from reconmatrix.core.domain.cms import CMSDetection
from reconmatrix.core.domain.host import Host
from reconmatrix.core.domain.target import Target
from reconmatrix.infrastructure.persistence.db import create_session_factory
from reconmatrix.infrastructure.persistence.repositories.bundle import RepositoryBundle
from reconmatrix.plugins.cms.cms_detection import CMSDetectionPlugin
from reconmatrix.plugins.cms.fingerprints import detect_cms, extract_generator
from reconmatrix.plugins.cms.wordpress import (
    looks_like_wordpress,
    parse_readme_version,
    parse_wp_assets,
)
from reconmatrix.reporting import aggregations as agg


def test_detect_wordpress_from_generator_and_body() -> None:
    body = (
        '<meta name="generator" content="WordPress 6.4.2">'
        '<link href="/wp-content/themes/x/style.css">'
    )
    matches = detect_cms({}, body)
    wp = next(m for m in matches if m.cms == "WordPress")
    assert wp.version == "6.4.2"
    assert wp.confidence >= 50
    assert "generator" in wp.methods and "body" in wp.methods


def test_detect_drupal_from_header() -> None:
    matches = detect_cms({"X-Generator": "Drupal 10 (https://www.drupal.org)"}, "")
    drupal = next(m for m in matches if m.cms == "Drupal")
    assert drupal.version == "10"
    assert "header" in drupal.methods


def test_detect_shopify_from_header() -> None:
    matches = detect_cms({"X-ShopId": "12345", "X-Shopify-Stage": "production"}, "")
    assert any(m.cms == "Shopify" for m in matches)


def test_detect_aspnet_version() -> None:
    matches = detect_cms({"X-AspNet-Version": "4.0.30319"}, "")
    aspnet = next(m for m in matches if m.cms == "ASP.NET")
    assert aspnet.version == "4.0.30319"


def test_detect_nextjs_from_body() -> None:
    matches = detect_cms({}, 'app<script src="/_next/static/chunks/main.js"></script>')
    assert any(m.cms == "Next.js" for m in matches)


def test_weak_single_signal_below_threshold_is_not_reported() -> None:
    # A lone generic "Joomla" body mention (weight 15) is below the 30 threshold.
    matches = detect_cms({}, "we love Joomla community")
    assert not any(m.cms == "Joomla" for m in matches)


def test_no_false_positive_on_plain_html() -> None:
    assert detect_cms({"Server": "nginx"}, "<html><body>hello</body></html>") == []


def test_extract_generator() -> None:
    assert extract_generator('<meta name="generator" content="Ghost 5.0">') == "Ghost 5.0"
    assert extract_generator("<html></html>") == ""


def test_wordpress_asset_and_version_helpers() -> None:
    body = (
        '<link href="/wp-content/themes/twentytwentyfour/style.css">'
        '<script src="/wp-content/plugins/woocommerce/x.js"></script>'
        '<script src="/wp-content/plugins/yoast-seo/y.js"></script>'
    )
    theme, plugins = parse_wp_assets(body)
    assert theme == "twentytwentyfour"
    assert plugins == ["woocommerce", "yoast-seo"]
    assert parse_readme_version("<h1>WordPress</h1><br>Version 6.4.2<br>") == "6.4.2"
    assert looks_like_wordpress(body, "")


def test_plugin_parse_yields_detections_with_wp_details(tmp_path: Path) -> None:
    import json

    log = tmp_path / "cms.log"
    record = {
        "url": "https://blog.example.com",
        "headers": {},
        "body": '<meta name="generator" content="WordPress 6.4">/wp-content/themes/x/s.css',
        "wp": {"rest_api": True, "xmlrpc": False, "theme": "x", "plugins": ["woocommerce"]},
    }
    log.write_text(json.dumps(record) + "\n")
    from reconmatrix.application.plugins.result import RawOutput

    raw = RawOutput("cms-detection", log, exit_code=0, duration_seconds=0.1, line_count=1)
    detections = list(CMSDetectionPlugin().parse(raw))
    wp = next(d for d in detections if d.cms_name == "WordPress")
    assert wp.host_url == "https://blog.example.com"
    assert wp.version == "6.4"
    assert wp.details["rest_api"] is True
    assert wp.details["plugins"] == ["woocommerce"]


def test_cms_repo_upsert_keeps_strongest_and_merges(tmp_path: Path) -> None:
    repos = RepositoryBundle.create(create_session_factory(tmp_path / "t.db")(), "s")
    repos.scan.create("s", Target.from_string("example.com"))
    host_id = repos.hosts.upsert(Host(url="https://x.example.com", is_live=True))
    repos.commit()

    repos.cms.upsert(
        CMSDetection(host_url="https://x.example.com", cms_name="WordPress",
                     confidence=50, detection_methods=["body"]),
        host_id,
    )
    repos.cms.upsert(
        CMSDetection(host_url="https://x.example.com", cms_name="WordPress",
                     confidence=90, detection_methods=["generator"], version="6.4"),
        host_id,
    )
    repos.commit()
    stored = repos.cms.list_all()
    assert len(stored) == 1
    assert stored[0].confidence == 90
    assert stored[0].version == "6.4"
    assert set(stored[0].detection_methods) == {"body", "generator"}


def test_cms_summary_aggregation() -> None:
    detections = [
        {"cms_name": "WordPress", "version": "6.4"},
        {"cms_name": "WordPress", "version": "6.3"},
        {"cms_name": "Drupal", "version": None},
    ]
    summary = agg.cms_summary(detections)
    assert summary["wordpress_hosts"] == 2
    assert summary["total"] == 3
    top = summary["breakdown"][0]
    assert top["label"] == "WordPress" and top["count"] == 2
    assert top["versions"] == ["6.3", "6.4"]


def test_report_maps_host_and_counts(tmp_path: Path) -> None:
    repos = RepositoryBundle.create(create_session_factory(tmp_path / "t.db")(), "s")
    repos.scan.create("s", Target.from_string("example.com"))
    repos.hosts.upsert(Host(url="https://x.example.com", is_live=True))
    repos.commit()
    ctx = SimpleNamespace(repos=repos)
    detections = [
        CMSDetection(host_url="https://x.example.com", cms_name="Drupal", confidence=90,
                     detection_methods=["header"], version="10")
    ]
    assert CMSDetectionPlugin().report(detections, ctx) == 1
    assert repos.cms.list_all()[0].cms_name == "Drupal"
