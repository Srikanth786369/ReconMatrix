"""``reconmatrix doctor`` environment checks and OS-aware install hints (probes injected —
no reliance on what is installed on the test machine)."""

from __future__ import annotations

import os
from importlib import metadata
from pathlib import Path

import pytest
from typer.testing import CliRunner

import reconmatrix.cli.commands.doctor as doctor_cmd
from reconmatrix.bootstrap import build_default_registry
from reconmatrix.cli import environment as env
from reconmatrix.cli.app import app
from reconmatrix.cli.doctor import gather_tool_statuses
from reconmatrix.cli.environment import Level, Platform


def test_python_version_gate() -> None:
    assert env.check_python((3, 12, 3)).level is Level.OK
    assert env.check_python((3, 11, 9)).level is Level.ERROR


def test_virtualenv_detection() -> None:
    assert env.check_virtualenv("/p/.venv", "/usr").level is Level.OK
    assert env.check_virtualenv("/usr", "/usr").level is Level.INFO


def _requires(reqs: list[str]):  # type: ignore[no-untyped-def]
    return lambda _dist: reqs


def _versions(table: dict[str, str]):  # type: ignore[no-untyped-def]
    def version_of(dist: str) -> str:
        if dist not in table:
            raise metadata.PackageNotFoundError(dist)
        return table[dist]

    return version_of


def test_requirements_ok_missing_old_and_optional() -> None:
    reqs = ["rich>=13.7", "typer>=0.12", "reportlab>=4.0; extra == 'pdf'",
            "pytest>=8.0; extra == 'dev'"]
    ok = env.check_requirements(
        _requires(reqs), _versions({"reconmatrix-recon": "0.1.0", "rich": "15.0.0",
                                    "typer": "0.27.3"})
    )
    assert ok[0].level is Level.OK
    assert any(c.name == "Optional: PDF reports" and c.level is Level.INFO for c in ok)
    # dev extras missing is not worth a line at all
    assert not any("pytest" in c.detail for c in ok)

    bad = env.check_requirements(
        _requires(reqs), _versions({"reconmatrix-recon": "0.1.0", "rich": "13.6.9"})
    )
    assert bad[0].level is Level.ERROR
    assert "rich 13.6.9 is older than required 13.7" in bad[0].detail
    assert "typer missing" in bad[0].detail


def test_version_tuple_handles_prerelease_suffixes() -> None:
    assert env._version_tuple("2.14.1") == (2, 14, 1)
    assert env._version_tuple("1.0rc1") == (1, 0)
    assert env._version_tuple("13.7") > env._version_tuple("13.6.9")


def _exe(directory: Path, name: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text("#!/bin/sh\n")
    path.chmod(0o755)
    return path


def test_path_conflicts_reported_only_for_distinct_executables(tmp_path: Path) -> None:
    first = _exe(tmp_path / "a", "httpx")
    _exe(tmp_path / "b", "httpx")
    link_dir = tmp_path / "c"
    link_dir.mkdir()
    (link_dir / "nmap").symlink_to(_exe(tmp_path / "d", "nmap"))
    _exe(tmp_path / "d", "nmap")  # same file reached twice → not a conflict
    path = os.pathsep.join(str(tmp_path / d) for d in ("a", "b", "c", "d"))
    checks = env.check_path_conflicts(["httpx", "nmap", "absent"], path)
    assert [c.name for c in checks] == ["PATH conflict: httpx"]
    assert checks[0].level is Level.WARN
    assert str(first) in checks[0].detail


def test_httpx_identity() -> None:
    pd = "[INF] Current Version: v1.12.0"
    assert env.check_httpx_identity(lambda: pd, installed=True).level is Level.OK  # type: ignore[union-attr]
    python_cli = "Usage: httpx [OPTIONS] URL\nError: No such option: -v"
    assert env.check_httpx_identity(lambda: python_cli, installed=True).level is Level.ERROR  # type: ignore[union-attr]
    assert env.check_httpx_identity(lambda: None, installed=False) is None


def test_workspace_writable_and_not(tmp_path: Path) -> None:
    assert env.check_workspace(tmp_path / "new" / "deeper").level is Level.OK
    assert not (tmp_path / "new").exists()  # a check never creates anything
    locked = tmp_path / "locked"
    locked.mkdir()
    locked.chmod(0o500)
    try:
        if os.access(locked, os.W_OK):  # running as root: permissions are not enforced
            pytest.skip("root bypasses directory permissions")
        assert env.check_workspace(locked / "out").level is Level.ERROR
    finally:
        locked.chmod(0o700)


def test_config_errors_are_reported_not_raised() -> None:
    def broken() -> None:
        raise ValueError("concurrency.max_ram_mb\n  Input should be a valid integer")

    check = env.check_config(broken)
    assert check.level is Level.ERROR
    assert "concurrency.max_ram_mb" in check.detail


def test_raw_socket_check() -> None:
    assert env.check_raw_sockets(lambda: 0).level is Level.OK
    assert env.check_raw_sockets(lambda: 1000).level is Level.INFO


def test_detect_platform_reads_os_release(tmp_path: Path) -> None:
    release = tmp_path / "os-release"
    release.write_text('ID=fedora\nPRETTY_NAME="Fedora Linux 41"\n')
    found = env.detect_platform(release, which=lambda b: "/usr/bin/dnf" if b == "dnf" else None)
    assert found == Platform("fedora", "Fedora Linux 41", "dnf")


@pytest.mark.parametrize(
    ("binary", "pm", "generic", "expected"),
    [
        ("dig", "apt", None, "sudo apt install dnsutils"),
        ("dig", "dnf", None, "sudo dnf install bind-utils"),
        ("tesseract", "pacman", None, "sudo pacman -S tesseract"),
        # an apt-only generic hint is never offered on a non-apt system
        ("whatweb", "dnf", "sudo apt install whatweb", None),
        # cross-platform Go install kept, with the build prerequisite prefixed
        ("naabu", "apt", "go install x/naabu@latest",
         "sudo apt install libpcap-dev && go install x/naabu@latest"),
        ("subfinder", None, "go install x/subfinder@latest", "go install x/subfinder@latest"),
    ],
)
def test_platform_install_hints(binary: str, pm: str | None, generic: str | None,
                                expected: str | None) -> None:
    assert env.platform_install_hint(binary, Platform("x", "x", pm), generic) == expected


def test_whois_counts_as_used_through_optional_binaries() -> None:
    statuses = {
        s.binary: s
        for s in gather_tool_statuses(
            build_default_registry(), which=lambda b: None, version=lambda b: None
        )
    }
    assert set(statuses["whois"].used_by) == {"whois (optional)", "ip-enrichment (optional)"}
    assert statuses["rustscan"].used_by == []  # a known tool no plugin runs


def _stub_tools(monkeypatch: pytest.MonkeyPatch, checks: list[env.Check]) -> None:
    monkeypatch.setattr(doctor_cmd, "gather_environment_checks", lambda binaries: checks)
    monkeypatch.setattr(
        doctor_cmd, "gather_tool_statuses",
        lambda registry: gather_tool_statuses(registry, which=lambda b: None,
                                              version=lambda b: None),
    )


def test_doctor_exit_code_reflects_errors_only(monkeypatch: pytest.MonkeyPatch) -> None:
    runner = CliRunner()
    _stub_tools(monkeypatch, [env.Check(Level.WARN, "PATH conflict: x", "two copies")])
    result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 0, result.output  # missing optional tools are not errors
    assert "0 error(s), 1 warning(s)" in result.output

    _stub_tools(monkeypatch, [env.Check(Level.ERROR, "Python dependencies", "rich missing")])
    assert runner.invoke(app, ["doctor"]).exit_code == 1


def test_doctor_fix_prints_commands_without_running_them(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_tools(monkeypatch, [])
    monkeypatch.setattr(doctor_cmd, "detect_platform", lambda: Platform("ubuntu", "Ubuntu", "apt"))
    result = CliRunner().invoke(app, ["doctor", "--fix"])
    flat = " ".join(result.output.split())
    assert "sudo apt install dnsutils" in flat
    assert "Review each command before running it" in flat
    # optional extras no plugin runs are not pushed as fixes
    assert "rustscan:" not in flat
