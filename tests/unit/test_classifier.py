from __future__ import annotations

from reconmatrix.application.services.classifier import classify_url
from reconmatrix.core.domain.url import URL
from reconmatrix.core.enums import URLCategory


def _url(raw: str) -> URL:
    return URL.from_raw(raw, raw, "gau")


def test_classifies_admin_login_and_api_paths() -> None:
    categories = classify_url(_url("https://api.example.com/api/v1/admin/login?redirect=/home"))
    assert categories == {
        URLCategory.ADMIN,
        URLCategory.LOGIN,
        URLCategory.API,
        URLCategory.REST,
        URLCategory.REDIRECT,
    }


def test_classifies_backup_file_as_interesting() -> None:
    assert classify_url(_url("https://example.com/backup.sql")) == {URLCategory.INTERESTING}


def test_classifies_javascript_as_static_and_javascript() -> None:
    assert classify_url(_url("https://example.com/app.js")) == {
        URLCategory.JAVASCRIPT,
        URLCategory.STATIC,
    }


def test_classifies_graphql_and_swagger() -> None:
    assert URLCategory.GRAPHQL in classify_url(_url("https://example.com/graphql"))
    assert URLCategory.SWAGGER in classify_url(_url("https://example.com/swagger-ui/"))


def test_plain_content_page_gets_no_categories() -> None:
    assert classify_url(_url("https://example.com/about-us")) == set()
