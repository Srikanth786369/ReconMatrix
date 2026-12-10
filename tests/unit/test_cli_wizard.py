"""CLI wizard + doctor: dependency/key gathering, scope resolution, banner, and the
interactive wizard flow (run_scan stubbed, prompts fed via CliRunner input).
"""

from __future__ import annotations

from rich.console import Console
from typer.testing import CliRunner

import reconmatrix.cli.commands.wizard as wizard_cmd
from reconmatrix.bootstrap import build_default_registry
from reconmatrix.cli.app import app
from reconmatrix.cli.banner import get_version, render_banner
from reconmatrix.cli.commands.wizard import (
    enabled_module_count,
    estimate_duration_range,
    format_duration_estimate,
    parse_exclusions,
    resolve_disabled,
    resolve_target,
)
from reconmatrix.cli.doctor import (
    KeyStatus,
    ToolStatus,
    gather_key_statuses,
    gather_tool_statuses,
    render_doctor,
)
from reconmatrix.core.enums import ScanMode, ScanStatus
from reconmatrix.infrastructure.config.settings import Settings

runner = CliRunner()


def test_gather_tool_statuses_marks_installed_and_used_by() -> None:
    installed = {"subfinder", "httpx", "nmap"}
    statuses = gather_tool_statuses(
        build_default_registry(),
        which=lambda b: f"/usr/bin/{b}" if b in installed else None,
        version=lambda b: f"{b} 1.2.3",
    )
    by_binary = {s.binary: s for s in statuses}
    assert by_binary["subfinder"].installed
    assert by_binary["subfinder"].version == "subfinder 1.2.3"
    assert "subfinder" in by_binary["subfinder"].used_by
    # httpx is required by both the host probe and the URL probe
    assert set(by_binary["httpx"].used_by) >= {"httpx", "httpx-url-probe"}
    # a planned-but-uninstalled tool shows missing, no version
    assert not by_binary["rustscan"].installed
    assert by_binary["rustscan"].version is None


def test_gather_key_statuses_reflects_configuration(monkeypatch) -> None:
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    settings = Settings(api_keys={"shodan_key": "abc"})
    by_name = {k.name: k for k in gather_key_statuses(settings)}
    assert by_name["Shodan API"].configured
    assert not by_name["VirusTotal API"].configured
    assert not by_name["GitHub Token"].configured


def test_github_token_detected_from_env(monkeypatch) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_x")
    by_name = {k.name: k for k in gather_key_statuses(Settings())}
    assert by_name["GitHub Token"].configured


def test_resolve_target() -> None:
    assert resolve_target(1, "example.com") == "example.com"
    assert resolve_target(2, "example.com") == "*.example.com"
    assert resolve_target(2, "*.example.com") == "*.example.com"  # not doubled
    assert resolve_target(3, "a.com, b.com, c.com") == "a.com"


def test_parse_exclusions_splits_and_dedupes() -> None:
    assert parse_exclusions("") == []
    assert parse_exclusions("*.internal.example.com") == ["*.internal.example.com"]
    assert parse_exclusions("a.example.com, b.example.com  a.example.com") == [
        "a.example.com",
        "b.example.com",
    ]


def test_resolve_disabled_merges_base_and_flags_unknown() -> None:
    known = {"gau", "katana", "subfinder"}
    disabled, unknown = resolve_disabled(known, "katana, nope", base_disabled={"gau"})
    assert disabled == {"gau", "katana"}
    assert unknown == ["nope"]
    # a base-disabled name not in the known set is dropped, not carried through
    disabled2, _ = resolve_disabled(known, "", base_disabled={"retired-plugin"})
    assert disabled2 == set()


def test_estimate_duration_range_is_ordered_and_scales_with_mode() -> None:
    fast = estimate_duration_range(ScanMode.FAST, 40)
    normal = estimate_duration_range(ScanMode.NORMAL, 40)
    deep = estimate_duration_range(ScanMode.DEEP, 40)
    assert fast[0] < fast[1] and normal[0] < normal[1]  # low < high
    assert fast[1] < normal[1] < deep[1]  # deeper modes take longer
    # more modules → longer estimate
    assert estimate_duration_range(ScanMode.NORMAL, 10)[1] < normal[1]


def test_format_duration_estimate_uses_minutes_over_90s() -> None:
    assert format_duration_estimate(30, 60) == "~30s–60s"
    assert "min" in format_duration_estimate(240, 900)


def test_enabled_module_count_excludes_disabled() -> None:
    assert enabled_module_count({"a", "b", "c"}, {"b"}) == 2
    assert enabled_module_count({"a", "b"}, {"unknown"}) == 2  # unknown disables nothing


def test_wizard_threads_exclusions_and_disabled_modules(monkeypatch) -> None:
    captured: dict[str, object] = {}

    def fake_execute(target: str, settings: Settings, **kwargs: object) -> tuple[str, ScanStatus]:
        captured.update(kwargs)
        captured["target"] = target
        return "abc", ScanStatus.COMPLETED

    monkeypatch.setattr(wizard_cmd, "gather_tool_statuses", lambda registry: [])
    monkeypatch.setattr(wizard_cmd, "gather_key_statuses", lambda settings: [])
    monkeypatch.setattr(wizard_cmd, "execute_scan", fake_execute)
    # scope=1, target, profile=2, output=blank, wpscan=n, disable="gau", exclude=pattern,
    # rate-limit=blank, threads=blank, start=y
    result = runner.invoke(
        app,
        ["wizard"],
        input="1\nexample.com\n2\n\nn\ngau\n*.internal.example.com\n\n\ny\n",
    )
    assert result.exit_code == 0, result.output
    assert captured["excluded_patterns"] == ["*.internal.example.com"]
    assert "gau" in captured["disabled_plugins"]  # type: ignore[operator]


def test_banner_renders() -> None:
    assert isinstance(get_version(), str)
    console = Console(force_terminal=True)
    with console.capture() as cap:
        render_banner(console)
    assert "ReconMatrix 01" in cap.get()


def test_render_doctor_shows_installed_and_missing() -> None:
    tools = [
        ToolStatus("subfinder", "Subfinder", "subdomain", True, "v1", ["subfinder"]),
        ToolStatus("amass", "Amass", "subdomain", False, None, ["amass"]),
        ToolStatus("rustscan", "RustScan", "ports", False, None, []),
    ]
    keys = [KeyStatus("Shodan API", "RECONMATRIX_API_KEYS__SHODAN_KEY", False)]
    console = Console(force_terminal=True, width=120)
    with console.capture() as cap:
        render_doctor(console, tools, keys)
    out = cap.get()
    assert "installed" in out and "missing" in out
    # a known tool that no plugin runs is an optional extra, not a failure
    assert "optional extra" in out


def test_wizard_flow_launches_scan(monkeypatch) -> None:
    captured: dict[str, object] = {}

    def fake_execute(target: str, settings: Settings, **kwargs: object) -> tuple[str, ScanStatus]:
        captured["target"] = target
        captured["settings"] = settings
        return "deadbeef", ScanStatus.COMPLETED

    # avoid running real tool --version probes during the wizard's doctor preflight
    monkeypatch.setattr(wizard_cmd, "gather_tool_statuses", lambda registry: [])
    monkeypatch.setattr(wizard_cmd, "gather_key_statuses", lambda settings: [])
    monkeypatch.setattr(wizard_cmd, "execute_scan", fake_execute)

    # scope=1, target=example.com, profile=3 (deep), output=default, wpscan=n,
    # disable-modules=blank, exclude-hosts=blank, rate-limit=blank, threads=blank, start=y
    result = runner.invoke(app, ["wizard"], input="1\nexample.com\n3\n\nn\n\n\n\n\ny\n")
    assert result.exit_code == 0, result.output
    assert captured["target"] == "example.com"
    settings = captured["settings"]
    assert isinstance(settings, Settings)
    assert settings.scan_mode is ScanMode.DEEP


def test_wizard_multiple_domains_runs_all(monkeypatch) -> None:
    captured: dict[str, object] = {}
    monkeypatch.setattr(wizard_cmd, "gather_tool_statuses", lambda registry: [])
    monkeypatch.setattr(wizard_cmd, "gather_key_statuses", lambda settings: [])
    monkeypatch.setattr(
        wizard_cmd, "_execute_multi",
        lambda parsed, settings, **k: captured.update(domains=list(parsed.domains)),
    )
    monkeypatch.setattr(
        wizard_cmd, "execute_scan", lambda *a, **k: captured.update(single=True)
    )
    # scope answer is a comma list (→ "multiple domains"), profile=2, then blanks + start=y
    result = runner.invoke(app, ["wizard"], input="a.com, b.com\n2\n\nn\n\n\n\n\ny\n")
    assert result.exit_code == 0, result.output
    assert captured["domains"] == ["a.com", "b.com"]  # all scanned, not just the first
    assert "single" not in captured  # routed to the multi-unit path


def test_wizard_scope_file_runs_all_entries(monkeypatch, tmp_path) -> None:
    scope = tmp_path / "scope.txt"
    scope.write_text("one.com\ntwo.com\n# a comment\nthree.com\n")
    captured: dict[str, object] = {}
    monkeypatch.setattr(wizard_cmd, "gather_tool_statuses", lambda registry: [])
    monkeypatch.setattr(wizard_cmd, "gather_key_statuses", lambda settings: [])
    monkeypatch.setattr(
        wizard_cmd, "_execute_multi",
        lambda parsed, settings, **k: captured.update(domains=list(parsed.domains)),
    )
    monkeypatch.setattr(
        wizard_cmd, "execute_scan", lambda *a, **k: captured.update(single=True)
    )
    # scope menu "4" (scope file) → path → profile=2 → blanks → start=y
    result = runner.invoke(app, ["wizard"], input=f"4\n{scope}\n2\n\nn\n\n\n\n\ny\n")
    assert result.exit_code == 0, result.output
    assert captured["domains"] == ["one.com", "two.com", "three.com"]
    assert "single" not in captured


def test_wizard_single_domain_still_uses_single_path(monkeypatch) -> None:
    captured: dict[str, object] = {}
    monkeypatch.setattr(wizard_cmd, "gather_tool_statuses", lambda registry: [])
    monkeypatch.setattr(wizard_cmd, "gather_key_statuses", lambda settings: [])
    monkeypatch.setattr(
        wizard_cmd, "_execute_multi", lambda *a, **k: captured.update(multi=True)
    )
    monkeypatch.setattr(
        wizard_cmd, "execute_scan",
        lambda target, settings, **k: captured.update(target=target),
    )
    result = runner.invoke(app, ["wizard"], input="1\nexample.com\n2\n\nn\n\n\n\n\ny\n")
    assert result.exit_code == 0, result.output
    assert captured["target"] == "example.com"
    assert "multi" not in captured


def test_wizard_abort_does_not_scan(monkeypatch) -> None:
    called = {"ran": False}
    monkeypatch.setattr(wizard_cmd, "gather_tool_statuses", lambda registry: [])
    monkeypatch.setattr(wizard_cmd, "gather_key_statuses", lambda settings: [])
    monkeypatch.setattr(
        wizard_cmd, "execute_scan", lambda *a, **k: called.__setitem__("ran", True)
    )
    # answer the final confirm with 'n' (modules/exclusions/rate/threads left blank)
    result = runner.invoke(app, ["wizard"], input="1\nexample.com\n2\n\nn\n\n\n\n\nn\n")
    assert result.exit_code != 0 or not called["ran"]
    assert not called["ran"]


# --- Regression: "Error: 'instore.co.in1' is not a valid integer." -----------------------
# Root cause: the first wizard prompt ("Scope type") was int-typed, so typing the domain
# there hit Click's integer converter. It now accepts a menu number OR the target.
def _fake_scan(monkeypatch) -> dict[str, object]:  # type: ignore[no-untyped-def]
    captured: dict[str, object] = {}

    def fake_execute(target: str, settings: Settings, **kwargs: object) -> tuple[str, ScanStatus]:
        captured["target"] = target
        captured["settings"] = settings
        return "deadbeef", ScanStatus.COMPLETED

    monkeypatch.setattr(wizard_cmd, "gather_tool_statuses", lambda registry: [])
    monkeypatch.setattr(wizard_cmd, "gather_key_statuses", lambda settings: [])
    monkeypatch.setattr(wizard_cmd, "execute_scan", fake_execute)
    return captured


def test_parse_scope_answer_accepts_number_or_target() -> None:
    from reconmatrix.cli.commands.wizard import parse_scope_answer

    assert parse_scope_answer("1") == (1, None)
    assert parse_scope_answer(" 2 ") == (2, None)
    assert parse_scope_answer("4") == (5, None)  # scope file
    assert parse_scope_answer("5") == (5, None)  # legacy scope-file number
    assert parse_scope_answer("instore.co.in") == (1, "instore.co.in")
    assert parse_scope_answer("*.example.com") == (2, "*.example.com")
    assert parse_scope_answer("a.com,b.com") == (3, "a.com,b.com")


def test_parse_scope_answer_rejects_out_of_range_number() -> None:
    import pytest

    from reconmatrix.cli.commands.wizard import parse_scope_answer
    from reconmatrix.core.exceptions import ScopeError

    with pytest.raises(ScopeError, match="choose 1-4"):
        parse_scope_answer("9")


def test_parse_profile_answer_numbers_and_names() -> None:
    from reconmatrix.cli.commands.wizard import parse_profile_answer

    assert parse_profile_answer("1") is ScanMode.FAST
    assert parse_profile_answer("Deep") is ScanMode.DEEP


def test_wizard_accepts_domain_typed_at_first_prompt(monkeypatch) -> None:
    captured = _fake_scan(monkeypatch)
    # target typed straight into the scope prompt, then profile=2 and the defaults
    result = runner.invoke(app, ["wizard"], input="instore.co.in\n2\n\nn\n\n\n\n\ny\n")
    assert result.exit_code == 0, result.output
    assert "not a valid integer" not in result.output
    assert captured["target"] == "instore.co.in"


def test_wizard_offers_fix_for_unknown_suffix(monkeypatch) -> None:
    captured = _fake_scan(monkeypatch)
    # "instore.co.in1" → warning + "Use instore.co.in instead?" (accepted with Enter)
    result = runner.invoke(app, ["wizard"], input="instore.co.in1\n\n2\n\nn\n\n\n\n\ny\n")
    assert result.exit_code == 0, result.output
    assert "did you mean instore.co.in?" in result.output
    assert captured["target"] == "instore.co.in"


def test_wizard_reprompts_on_invalid_answers(monkeypatch) -> None:
    captured = _fake_scan(monkeypatch)
    # bad scope number → re-ask; IP target → re-ask; bad profile word → re-ask
    result = runner.invoke(
        app, ["wizard"], input="9\n10.0.0.1\nexample.com\nturbo\nfast\n\nn\n\n\n\n\ny\n"
    )
    assert result.exit_code == 0, result.output
    assert "choose 1-4" in result.output
    assert "IP address/CIDR" in result.output
    assert "not a profile" in result.output
    assert captured["target"] == "example.com"
    assert captured["settings"].scan_mode is ScanMode.FAST  # type: ignore[attr-defined]
