"""Parameter security-classification tests — the backbone of the next-stage target files."""

from __future__ import annotations

from reconmatrix.application.services.parameter_classifier import (
    ParamCategory,
    classify_parameter,
    classify_parameters,
)


def test_single_token_categories() -> None:
    assert classify_parameter("id") == {ParamCategory.SQLI}
    assert classify_parameter("q") == {ParamCategory.XSS}
    assert classify_parameter("cmd") == {ParamCategory.COMMAND_INJECTION}
    assert classify_parameter("token") == {ParamCategory.AUTH}


def test_multi_category_parameters() -> None:
    # ``url`` is both an open-redirect and an SSRF candidate.
    assert classify_parameter("url") == {ParamCategory.REDIRECT, ParamCategory.SSRF}
    # ``file`` is a path-traversal (LFI) and upload candidate.
    assert classify_parameter("file") == {ParamCategory.LFI, ParamCategory.UPLOAD}


def test_camelcase_and_underscore_tokenization() -> None:
    # userId -> {user, id} -> USER + SQLI, no substring false positives.
    assert classify_parameter("userId") == {ParamCategory.USER, ParamCategory.SQLI}
    assert classify_parameter("return_url") == {ParamCategory.REDIRECT, ParamCategory.SSRF}


def test_multiword_keyword_matches_whole_name() -> None:
    assert classify_parameter("access_token") == {ParamCategory.AUTH}
    assert classify_parameter("api_key") == {ParamCategory.AUTH}


def test_no_substring_false_positive() -> None:
    # "width" contains "id" but must not classify as SQLi (token-based matching).
    assert classify_parameter("width") == set()
    assert classify_parameter("") == set()
    assert classify_parameter("---") == set()


def test_classify_parameters_unions() -> None:
    assert classify_parameters(["id", "q", "unknownparam"]) == {
        ParamCategory.SQLI,
        ParamCategory.XSS,
    }
