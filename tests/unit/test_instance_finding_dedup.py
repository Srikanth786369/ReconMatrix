"""Finding dedup of the interesting_finding_detector (instance + query-variant collapse)."""

from __future__ import annotations

from reconmatrix.core.domain.finding import InterestingFinding
from reconmatrix.core.enums import FindingType
from reconmatrix.plugins.urls.interesting_finding_detector import dedupe_findings


def _devops(url: str, tool: str) -> InterestingFinding:
    return InterestingFinding(
        finding_type=FindingType.DEVOPS_TOOL, url=url, evidence=url, note=tool,
        source_plugin="interesting-finding-detector",
    )


def _login(url: str) -> InterestingFinding:
    return InterestingFinding(
        finding_type=FindingType.LOGIN_PAGE, url=url, evidence=url,
        source_plugin="interesting-finding-detector",
    )


def test_collapses_many_ticket_urls_to_one_per_instance() -> None:
    # Thousands of Jira ticket URLs under two instances collapse to two (path differs per
    # ticket, so instance dedup keys on host+tool, not path).
    findings = [
        _devops(f"http://ims.genians.com/jira/browse/GS-{i}", "jira") for i in range(500)
    ] + [
        _devops(f"http://ims.cloud.genians.com/jira/browse/GS-{i}", "jira") for i in range(300)
    ]
    out = list(dedupe_findings(findings))
    assert len(out) == 2
    assert {u.url for u in out} == {
        "http://ims.genians.com/jira/browse/GS-0",
        "http://ims.cloud.genians.com/jira/browse/GS-0",
    }


def test_keeps_distinct_tools_and_hosts() -> None:
    findings = [
        _devops("https://a.example.com/jira/", "jira"),
        _devops("https://a.example.com/grafana/", "grafana"),  # same host, different tool
        _devops("https://b.example.com/jira/", "jira"),  # different host, same tool
    ]
    assert len(list(dedupe_findings(findings))) == 3


def test_collapses_query_string_variants_of_one_login_page() -> None:
    # The same /login reached via hundreds of ?redirectTo= variants is one page.
    findings = [
        _login(f"https://sso.example.com/login?redirectTo=%2Fbrowse%2FGS-{i}")
        for i in range(400)
    ]
    out = list(dedupe_findings(findings))
    assert len(out) == 1
    assert out[0].url == "https://sso.example.com/login?redirectTo=%2Fbrowse%2FGS-0"


def test_keeps_distinct_login_paths() -> None:
    # Genuinely distinct login paths remain distinct testing targets.
    findings = [
        _login("https://x.com/login"),
        _login("https://x.com/login/facebook"),
        _login("https://x.com/login/redirect/forum"),
    ]
    assert len(list(dedupe_findings(findings))) == 3
