"""Behavioural tests for pure helpers inside the report's ``report.js``: the functions are
extracted from the shipped file and executed with Node (skipped when Node is absent), so the
tests exercise the exact code the report runs rather than a re-implementation."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

_REPORT_JS = (
    Path(__file__).resolve().parents[2]
    / "src/reconmatrix/reporting/templates/static/js/report.js"
)

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")


def _function_source(name: str) -> str:
    """Source of a top-level ``function name(...) {...}`` in report.js (brace-matched)."""
    text = _REPORT_JS.read_text(encoding="utf-8")
    start = re.search(rf"\n  function {name}\(", text)
    assert start, f"{name} not found in report.js"
    i = text.index("{", start.end())
    depth = 0
    for j in range(i, len(text)):
        depth += {"{": 1, "}": -1}.get(text[j], 0)
        if depth == 0:
            return text[start.start() : j + 1]
    raise AssertionError(f"unbalanced braces in {name}")


def _run(functions: list[str], expression: str) -> object:
    script = "\n".join(_function_source(f) for f in functions)
    script += f"\nprocess.stdout.write(JSON.stringify({expression}));"
    out = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


def test_safe_href_only_allows_http_and_https() -> None:
    result = _run(
        ["safeHref"],
        '["https://a.example/x", "HTTP://b.example", "javascript:alert(1)",'
        ' " javascript:alert(1)", "data:text/html,<b>", "//evil.example", "", null]'
        ".map(safeHref)",
    )
    assert result == ["https://a.example/x", "HTTP://b.example", None, None, None, None, None,
                      None]


def test_copy_values_one_per_line_deduped_and_flattened() -> None:
    rows = json.dumps(
        [
            {"u": "https://example.com/a"},
            {"u": "https://example.com/a"},  # duplicate collapsed
            {"u": ["https://example.com/b", "https://example.com/c"]},  # arrays flattened
            {"u": "https://example.com/q?x=\"1\"&y=é"},  # quotes/Unicode preserved
            {"u": "line1\nline2"},  # a record never spans two lines
            {"u": None},
            {"u": "   "},
        ]
    )
    result = _run(["copyValues"], f"copyValues({rows}, function (r) {{ return r.u; }})")
    assert result == (
        "https://example.com/a\nhttps://example.com/b\nhttps://example.com/c\n"
        'https://example.com/q?x="1"&y=é\nline1 line2'
    )


def test_table_header_is_appended_before_body() -> None:
    # renderTable is the single table builder; its <thead> must be attached before <tbody>.
    source = _function_source("renderTable")
    assert source.index("table.appendChild(thead)") < source.index("table.appendChild(tbody)")
    assert _REPORT_JS.read_text(encoding="utf-8").count('h("table"') == 1


def test_low_value_rows_are_not_hidden_by_default() -> None:
    assert "hideNoise: false" in _function_source("renderTable")


def test_table_header_css_cannot_shift_headers_below_rows() -> None:
    # Regression: a sticky header with a page-level `top` offset plus a later
    # `position: relative` override moved every header cell ~69-108px DOWN, so headers
    # rendered after the first data rows (measured in headless Chrome). Every rule for the
    # header cell must keep a zero offset and never re-declare position: relative.
    css = (_REPORT_JS.parents[1] / "css/report.css").read_text(encoding="utf-8")
    rules = re.findall(r"\.rf-table thead th\s*\{([^}]*)\}", css)
    assert rules, "header rule missing"
    for body in rules:
        assert "position: relative" not in body
        top = re.search(r"(?<![-\w])top:\s*([^;]+);", body)
        assert top is None or top.group(1).strip() == "0", top.group(1) if top else None
