"""Context-aware directory expansion rules — the intelligence behind adaptive discovery."""

from __future__ import annotations

from reconmatrix.application.services.directory_expansion import (
    detect_frameworks,
    expand_children,
    framework_paths,
    is_expandable,
)


def test_expand_children_of_interesting_dir() -> None:
    children = expand_children("/admin")
    assert "/admin/login" in children
    assert "/admin/api" in children
    assert "/admin/backup" in children


def test_expand_children_depluralizes() -> None:
    children = expand_children("/uploads")
    assert "/uploads/private" in children
    assert "/uploads/backup" in children


def test_expand_children_recurses_on_last_segment() -> None:
    # /admin/api expands by its 'api' segment.
    children = expand_children("/admin/api")
    assert "/admin/api/v1" in children
    assert "/admin/api/swagger" in children


def test_uninteresting_dir_is_not_expanded() -> None:
    assert expand_children("/images") == []
    assert expand_children("/") == []
    assert is_expandable("/admin") is True
    assert is_expandable("/images") is False


def test_detect_frameworks_from_tech_names() -> None:
    assert detect_frameworks(["WordPress 6.1", "PHP"]) == {"wordpress"}
    assert "laravel" in detect_frameworks(["Laravel"])
    assert "spring" in detect_frameworks(["Spring Boot"])
    assert detect_frameworks(["Nothing recognizable"]) == set()


def test_framework_paths_for_stack() -> None:
    assert "/telescope" in framework_paths(["laravel"])
    assert "/actuator" in framework_paths(["spring"])
    assert "/wp-admin/" in framework_paths(["wordpress"])
