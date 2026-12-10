"""Phase 13.3 secret detection: the scanner ruleset (masking/severity/line/entropy), the
plugin parse/report + dedup, and the secrets aggregation. Offline — no fetching."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from reconmatrix.application.pipeline.stage import STAGE_DEPENDENCIES, validate_dag
from reconmatrix.application.plugins.result import RawOutput
from reconmatrix.application.services.secret_scanner import (
    SecretMatch,
    context_snippet,
    mask_secret,
    scan_secrets,
)
from reconmatrix.core.domain.target import Target
from reconmatrix.core.enums import PipelineStage
from reconmatrix.infrastructure.persistence.db import create_session_factory
from reconmatrix.infrastructure.persistence.repositories.bundle import RepositoryBundle
from reconmatrix.plugins.secrets.secret_scanner import SecretScannerPlugin
from reconmatrix.reporting import aggregations as agg


def test_scan_secrets_detects_many_providers() -> None:
    text = "\n".join(
        [
            'const awsKey = "AKIAIOSFODNN7EXAMPLE";',
            'const stripe = "sk_' + 'live_abcdefghijklmnop1234";',
            'const gh = "ghp_0123456789abcdefghijklmnopqrstuvwxyz";',
            'const oa = "sk-abcDEF123ghiJKL456mnoPQR789stu";',
            'const an = "sk-ant-api03-abcDEF123ghiJKL456mnoPQR";',
            "mongodb://user:pass@cluster0.example.net/db",
            "-----BEGIN RSA PRIVATE KEY-----",
        ]
    )
    found = {m.secret_type for m in scan_secrets(text)}
    assert "AWS Access Key ID" in found
    assert "Stripe Secret Key" in found
    assert "GitHub Token" in found
    assert "OpenAI API Key" in found
    assert "Anthropic API Key" in found
    assert "MongoDB Connection String" in found
    assert "Private Key (PEM)" in found


def test_openai_rule_does_not_swallow_anthropic() -> None:
    matches = scan_secrets('key="sk-ant-api03-abcDEF123ghiJKL456mnoPQR"')
    types = {m.secret_type for m in matches}
    assert "Anthropic API Key" in types
    assert "OpenAI API Key" not in types  # negative lookahead excludes sk-ant-


def test_scan_secrets_line_numbers_and_severity() -> None:
    text = 'line one\nline two\nconst k = "AKIAIOSFODNN7EXAMPLE";\n'
    match = next(m for m in scan_secrets(text) if m.secret_type == "AWS Access Key ID")
    assert match.line == 3
    assert match.severity == "high"


def test_entropy_filter_rejects_low_entropy_generic_key() -> None:
    assert scan_secrets('api_key = "aaaaaaaaaaaaaaaaaaaa"') == []
    assert any(
        m.secret_type == "Generic API Key"
        for m in scan_secrets('api_key = "aB3xK9mP2qL7wR4tZ0"')
    )


def test_no_false_positives_on_prose() -> None:
    assert scan_secrets("The quick brown fox jumps over the lazy dog. Nothing to see.") == []


def test_mask_secret_hides_middle_and_shows_length() -> None:
    assert mask_secret("AKIAIOSFODNN7EXAMPLE") == "AKIA…LE (20)"
    assert mask_secret("short") == "•••••" + " (5)"


def test_value_hash_is_stable_and_not_raw() -> None:
    m = SecretMatch("X", "supersecretvalue", "s…ue (16)", 80, "high")
    assert m.value_hash == SecretMatch("X", "supersecretvalue", "", 0, "low").value_hash
    assert "supersecret" not in m.value_hash


def test_plugin_parse_and_report_dedup_and_findings(tmp_path: Path) -> None:
    import json

    log = tmp_path / "secret-scanner.log"
    row = {
        "secret_type": "AWS Access Key ID",
        "masked_value": "AKIA…LE (20)",
        "value_hash": "abc123",
        "confidence": 90,
        "severity": "high",
        "source": "https://x/app.js",
        "line_number": 3,
    }
    # same secret twice → deduped to one row
    log.write_text(json.dumps(row) + "\n" + json.dumps(row) + "\n")
    raw = RawOutput("secret-scanner", log, exit_code=0, duration_seconds=0.1, line_count=2)
    secrets = list(SecretScannerPlugin().parse(raw))
    assert len(secrets) == 2  # parse yields both; the repo dedups

    repos = RepositoryBundle.create(create_session_factory(tmp_path / "t.db")(), "s")
    repos.scan.create("s", Target.from_string("example.com"))
    repos.commit()
    ctx = SimpleNamespace(repos=repos)
    SecretScannerPlugin().report(secrets, ctx)
    repos.commit()
    stored = repos.secrets.list_all()
    assert len(stored) == 1  # deduped on (type, value_hash)
    assert stored[0].masked_value == "AKIA…LE (20)"
    # high-severity secret also became a finding lead
    assert any(f.finding_type.value == "config_exposure" for f in repos.findings.list_all())


def test_secrets_summary_merges_table_and_findings() -> None:
    findings = [{"finding_type": "git_exposure", "evidence": ".git/config", "note": None}]
    secrets = [
        {"secret_type": "AWS Access Key ID", "masked_value": "AKIA…LE (20)",
         "severity": "high", "source": "https://x/app.js"},
        {"secret_type": "Stripe Secret Key", "masked_value": "sk_l…34 (28)",
         "severity": "critical", "source": "https://x/pay.js"},
    ]
    summary = agg.secrets_summary(findings, secrets)
    assert summary["total"] == 3  # 2 secrets + 1 finding
    assert summary["secret_count"] == 2
    assert summary["critical"] == 2
    # secret-table samples lead (masked value + severity)
    assert summary["samples"][0]["evidence"].startswith("AKIA")


def test_secrets_summary_backward_compatible_findings_only() -> None:
    summary = agg.secrets_summary([{"finding_type": "env_exposure", "evidence": ".env"}])
    assert summary["total"] == 1
    assert summary["secret_count"] == 0


def test_secret_scanning_stage_wired() -> None:
    validate_dag()
    assert PipelineStage.URL_COLLECTION in STAGE_DEPENDENCIES[PipelineStage.SECRET_SCANNING]
    assert PipelineStage.SECRET_SCANNING in STAGE_DEPENDENCIES[PipelineStage.REPORT_GENERATION]


def test_context_snippet_redacts_raw_and_marks_line() -> None:
    text = 'a=1\nb=2\nconst k = "AKIAIOSFODNN7EXAMPLE"\nc=3\nd=4'
    snippet = context_snippet(text, "AKIAIOSFODNN7EXAMPLE", 3)
    assert "AKIAIOSFODNN7EXAMPLE" not in snippet  # raw never appears in the excerpt
    assert "AKIA…LE" in snippet  # masked form shown instead
    assert "→" in snippet  # the hit line is marked
    assert "a=1" in snippet and "d=4" in snippet  # radius-2 context on both sides


def test_context_snippet_truncates_minified_line() -> None:
    long_line = "x" * 5000 + 'key="AKIAIOSFODNN7EXAMPLE"' + "y" * 5000
    snippet = context_snippet(long_line, "AKIAIOSFODNN7EXAMPLE", 1)
    assert "AKIAIOSFODNN7EXAMPLE" not in snippet
    assert len(snippet) < 1000  # windowed around the hit, not the whole 10k line


def test_context_snippet_none_line() -> None:
    assert context_snippet("whatever", "x", None) == ""
