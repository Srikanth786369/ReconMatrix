"""Phase 13.9 employee/OSINT: the extractor (emails/social/phones/company + noise
filtering), people correlation, the plugin parse/report, and the summary aggregation."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from reconmatrix.application.pipeline.stage import STAGE_DEPENDENCIES, validate_dag
from reconmatrix.application.plugins.result import RawOutput
from reconmatrix.application.services.osint_extract import correlate_people, extract_osint
from reconmatrix.core.domain.target import Target
from reconmatrix.core.enums import PipelineStage
from reconmatrix.infrastructure.persistence.db import create_session_factory
from reconmatrix.infrastructure.persistence.repositories.bundle import RepositoryBundle
from reconmatrix.plugins.osint.employee_osint import EmployeeOsintPlugin
from reconmatrix.reporting import aggregations as agg

_SAMPLE = """
Contact us at john.doe@example-corp.com or jane@example-corp.com.
<a href="https://linkedin.com/in/john-doe">LinkedIn</a>
<a href="https://github.com/johndoe">GH</a> <a href="https://github.com/features">feat</a>
<a href="https://twitter.com/exampleco">tw</a> <a href="https://twitter.com/share">share</a>
tel:+1 (555) 123-4567
&copy; 2024 Example Corp
noise: hello@sentry.wixpress.com someimg@logo.png
"""


def test_extract_osint_kinds_and_noise_filtering() -> None:
    matches = extract_osint(_SAMPLE)
    by_kind: dict[str, set[str]] = {}
    for m in matches:
        by_kind.setdefault(m.kind, set()).add(m.value)

    assert "john.doe@example-corp.com" in by_kind["email"]
    assert "jane@example-corp.com" in by_kind["email"]
    # library/vendor + image noise filtered out
    assert not any("sentry" in e or ".png" in e for e in by_kind["email"])
    assert by_kind["linkedin"] == {"https://linkedin.com/in/john-doe"}
    # reserved github/twitter paths dropped
    assert "https://github.com/johndoe" in by_kind["github"]
    assert "https://github.com/features" not in by_kind.get("github", set())
    assert "https://twitter.com/exampleco" in by_kind["twitter"]
    assert "https://twitter.com/share" not in by_kind.get("twitter", set())
    assert "+15551234567" in by_kind["phone"]
    assert any("Example Corp" in c for c in by_kind["company"])


def test_subdomained_vendor_dsn_is_filtered() -> None:
    # A Sentry DSN lives on a subdomain of sentry.io, so the old right-after-@ noise anchor
    # missed it. It must be dropped — it is telemetry config, not a person.
    text = "sentry init 851b54d7fc0841a4b64fad1f07004dfc@o36448.ingest.us.sentry.io done"
    assert not any(m.kind == "email" for m in extract_osint(text))


def test_email_domain_scoping_keeps_only_target_domains() -> None:
    text = (
        "team: alice@hunter.io, bob@mail.hunter.io; "
        "partner ciaran@intercom.com; support help@zendesk.com"
    )
    scoped = {m.value for m in extract_osint(text, email_domains=frozenset({"hunter.io"}))}
    assert scoped == {"alice@hunter.io", "bob@mail.hunter.io"}
    # Without scoping the third-party emails are still extracted (scoping is opt-in).
    unscoped = {m.value for m in extract_osint(text) if m.kind == "email"}
    assert "ciaran@intercom.com" in unscoped


def test_correlate_people_groups_by_handle() -> None:
    matches = [
        {"kind": m.kind, "value": m.value, "handle": m.handle} for m in extract_osint(_SAMPLE)
    ]
    people = correlate_people(matches)
    john = next(p for p in people if p["identity"] == "johndoe")
    assert "john.doe@example-corp.com" in john["emails"]
    profile_types = {pr["type"] for pr in john["profiles"]}
    assert {"github", "linkedin"} <= profile_types


def test_plugin_parse_and_report(tmp_path: Path) -> None:
    log = tmp_path / "employee-osint.log"
    log.write_text(
        "\n".join(
            json.dumps(d)
            for d in [
                {"kind": "email", "value": "a@x.com", "handle": "a", "source": "https://x"},
                {"kind": "github", "value": "https://github.com/x", "handle": "x",
                 "source": "https://x"},
            ]
        )
        + "\n"
    )
    raw = RawOutput("employee-osint", log, exit_code=0, duration_seconds=0.1, line_count=2)
    entries = list(EmployeeOsintPlugin().parse(raw))
    assert {e.kind for e in entries} == {"email", "github"}

    repos = RepositoryBundle.create(create_session_factory(tmp_path / "t.db")(), "s")
    repos.scan.create("s", Target.from_string("example.com"))
    repos.commit()
    ctx = SimpleNamespace(repos=repos)
    assert EmployeeOsintPlugin().report(entries, ctx) == 2
    assert len(repos.osint.list_all()) == 2


def test_osint_summary_aggregation() -> None:
    entries = [
        {"kind": "email", "value": "john@x.com", "handle": "john"},
        {"kind": "github", "value": "https://github.com/john", "handle": "john"},
        {"kind": "phone", "value": "+15551234567", "handle": None},
    ]
    summary = agg.osint_summary(entries)
    assert summary["total"] == 3
    assert summary["emails"] == ["john@x.com"]
    assert summary["people_count"] == 1  # john correlated across email + github
    assert {row["label"] for row in summary["by_kind"]} == {"email", "github", "phone"}


def test_osint_stage_wired() -> None:
    validate_dag()
    assert PipelineStage.LIVE_HOST_DETECTION in STAGE_DEPENDENCIES[PipelineStage.OSINT_COLLECTION]
    assert PipelineStage.OSINT_COLLECTION in STAGE_DEPENDENCIES[PipelineStage.REPORT_GENERATION]
