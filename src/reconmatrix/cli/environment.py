"""Environment health checks for ``reconmatrix doctor`` — interpreter, packages, PATH,
workspace, config, privileges — plus OS-aware install guidance.

Every check is read-only: nothing is installed, created, or changed. Each returns a
:class:`Check` with an explicit level so the report separates hard errors from warnings,
optional recommendations, and passes. Gathering is split from rendering (and the probes are
injectable) so it is unit-testable without touching the real machine.
"""

from __future__ import annotations

import os
import re
import shutil
import sys
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from enum import StrEnum
from importlib import metadata
from pathlib import Path

from rich.console import Console
from rich.table import Table

_DIST = "reconmatrix-recon"
MIN_PYTHON = (3, 12)


_REQUIREMENT = re.compile(
    r"^(?P<name>[A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*(?:>=\s*(?P<min>[0-9][0-9.]*))?"
)
_EXTRA = re.compile(r"""extra\s*==\s*['"]([^'"]+)['"]""")


def _version_tuple(version: str) -> tuple[int, ...]:
    """Leading numeric components (``2.14.1`` → (2, 14, 1); ``1.0rc1`` → (1, 0))."""
    parts: list[int] = []
    for piece in version.split("."):
        digits = re.match(r"\d+", piece)
        if not digits:
            break
        parts.append(int(digits.group()))
        if digits.group() != piece:
            break
    return tuple(parts)


class Level(StrEnum):
    OK = "ok"
    INFO = "info"  # optional recommendation — nothing is broken
    WARN = "warn"  # works, but something will be skipped or may misbehave
    ERROR = "error"  # ReconMatrix (or a core feature) cannot work until fixed


@dataclass(frozen=True, slots=True)
class Check:
    level: Level
    name: str
    detail: str
    fix: str | None = None


# --------------------------------------------------------------------------------------
# OS / package-manager detection and install hints
# --------------------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class Platform:
    os_id: str  # e.g. "ubuntu", "fedora", "arch", "darwin"
    pretty: str
    package_manager: str | None  # "apt" | "dnf" | "pacman" | "zypper" | "apk" | "brew"


_PM_BY_BINARY = (
    ("apt-get", "apt"), ("dnf", "dnf"), ("pacman", "pacman"),
    ("zypper", "zypper"), ("apk", "apk"), ("brew", "brew"),
)  # fmt: skip

# System-packaged tools: package name per package manager (None = not packaged there).
_SYSTEM_PACKAGES: dict[str, dict[str, str | None]] = {
    "nmap": {"apt": "nmap", "dnf": "nmap", "pacman": "nmap", "zypper": "nmap",
             "apk": "nmap", "brew": "nmap"},
    "whois": {"apt": "whois", "dnf": "whois", "pacman": "whois", "zypper": "whois",
              "apk": "whois", "brew": "whois"},
    "dig": {"apt": "dnsutils", "dnf": "bind-utils", "pacman": "bind", "zypper": "bind-utils",
            "apk": "bind-tools", "brew": "bind"},
    "tesseract": {"apt": "tesseract-ocr", "dnf": "tesseract", "pacman": "tesseract",
                  "zypper": "tesseract-ocr", "apk": "tesseract-ocr", "brew": "tesseract"},
    "whatweb": {"apt": "whatweb", "dnf": None, "pacman": None, "zypper": None, "apk": None,
                "brew": None},
    "feroxbuster": {"apt": "feroxbuster", "dnf": None, "pacman": "feroxbuster",
                    "zypper": None, "apk": None, "brew": "feroxbuster"},
    "masscan": {"apt": "masscan", "dnf": "masscan", "pacman": "masscan", "zypper": None,
                "apk": None, "brew": "masscan"},
    "go": {"apt": "golang-go", "dnf": "golang", "pacman": "go", "zypper": "go", "apk": "go",
           "brew": "go"},
}  # fmt: skip

_INSTALL_VERB = {
    "apt": "sudo apt install",
    "dnf": "sudo dnf install",
    "pacman": "sudo pacman -S",
    "zypper": "sudo zypper install",
    "apk": "sudo apk add",
    "brew": "brew install",
}

# Build-time system libraries some Go tools need (naabu links libpcap).
_BUILD_DEPS: dict[str, dict[str, str]] = {
    "naabu": {"apt": "libpcap-dev", "dnf": "libpcap-devel", "pacman": "libpcap",
              "zypper": "libpcap-devel", "apk": "libpcap-dev", "brew": "libpcap"},
}  # fmt: skip


def detect_platform(
    os_release: Path = Path("/etc/os-release"),
    which: Callable[[str], str | None] = shutil.which,
) -> Platform:
    fields: dict[str, str] = {}
    if sys.platform == "darwin":
        fields = {"ID": "darwin", "PRETTY_NAME": "macOS"}
    elif os_release.is_file():
        for line in os_release.read_text(encoding="utf-8", errors="replace").splitlines():
            key, sep, value = line.partition("=")
            if sep:
                fields[key.strip()] = value.strip().strip('"')
    pm = next((name for binary, name in _PM_BY_BINARY if which(binary)), None)
    return Platform(
        os_id=fields.get("ID", sys.platform),
        pretty=fields.get("PRETTY_NAME", sys.platform),
        package_manager=pm,
    )


def platform_install_hint(binary: str, platform: Platform, generic: str | None) -> str | None:
    """Install command for ``binary`` on this platform. System-packaged tools use the
    detected package manager (only when the package exists there); Go/pipx/cargo installs
    are cross-platform and come from ``generic``. Build prerequisites are prefixed."""
    pm = platform.package_manager
    package = _SYSTEM_PACKAGES.get(binary, {}).get(pm or "")
    if pm and package:
        return f"{_INSTALL_VERB[pm]} {package}"
    hint = generic
    if hint and hint.startswith("sudo apt install") and pm != "apt":
        hint = None  # an apt-only hint is wrong here; fall through to "see homepage"
    build_dep = _BUILD_DEPS.get(binary, {}).get(pm or "")
    if hint and build_dep and pm:
        hint = f"{_INSTALL_VERB[pm]} {build_dep} && {hint}"
    return hint


# --------------------------------------------------------------------------------------
# Checks
# --------------------------------------------------------------------------------------
def check_python(version: tuple[int, ...] = tuple(sys.version_info[:3])) -> Check:
    found = ".".join(map(str, version))
    if version[:2] < MIN_PYTHON:
        return Check(
            Level.ERROR,
            "Python",
            f"{found} at {sys.executable} — ReconMatrix needs ≥3.12",
            "install Python 3.12+ and recreate .venv (scripts/setup_linux.sh)",
        )
    return Check(Level.OK, "Python", f"{found} ({sys.executable})")


def check_virtualenv(prefix: str = sys.prefix, base_prefix: str = sys.base_prefix) -> Check:
    if prefix != base_prefix:
        return Check(Level.OK, "Virtual environment", prefix)
    return Check(
        Level.INFO,
        "Virtual environment",
        "not running inside a venv",
        "recommended: python3 -m venv .venv && source .venv/bin/activate",
    )


def check_requirements(
    requires: Callable[[str], list[str] | None] = metadata.requires,
    version_of: Callable[[str], str] = metadata.version,
) -> list[Check]:
    """Every runtime requirement of the installed package is present and meets its ``>=``
    lower bound (the only specifier pyproject.toml uses; anything else is checked for
    presence). Missing optional extras are reported as recommendations, not errors."""
    try:
        reqs = requires(_DIST) or []
    except metadata.PackageNotFoundError:
        return [
            Check(Level.ERROR, "Package", f"{_DIST} is not installed", 'pip install -e ".[dev]"')
        ]

    checks: list[Check] = []
    problems: list[str] = []
    for spec in reqs:
        requirement, _, marker = spec.partition(";")
        match = _REQUIREMENT.match(requirement.strip())
        if not match:
            continue
        dist, minimum = match.group("name"), match.group("min")
        extra = _EXTRA.search(marker)
        try:
            installed = version_of(dist)
        except metadata.PackageNotFoundError:
            if extra and extra.group(1) == "pdf":
                checks.append(
                    Check(
                        Level.INFO,
                        "Optional: PDF reports",
                        f"{dist} not installed",
                        'pip install -e ".[pdf]"',
                    )
                )
            elif not extra:
                problems.append(f"{dist} missing")
            continue
        if not extra and minimum and _version_tuple(installed) < _version_tuple(minimum):
            problems.append(f"{dist} {installed} is older than required {minimum}")
    if problems:
        checks.insert(
            0,
            Check(
                Level.ERROR, "Python dependencies", "; ".join(problems), 'pip install -e ".[dev]"'
            ),
        )
    else:
        checks.insert(
            0,
            Check(
                Level.OK,
                "Python dependencies",
                f"{_DIST} {version_of(_DIST)} — all runtime requirements met",
            ),
        )
    return checks


def _all_on_path(binary: str, path: str) -> list[str]:
    seen: list[str] = []
    for directory in path.split(os.pathsep):
        candidate = Path(directory or ".") / binary
        if candidate.is_file() and os.access(candidate, os.X_OK):
            real = str(candidate.resolve())
            if real not in seen:
                seen.append(real)
    return seen


def check_path_conflicts(binaries: Iterable[str], path: str | None = None) -> list[Check]:
    """A tool name resolving to several *different* executables on PATH — the first one
    wins, which may not be the tool ReconMatrix expects."""
    path = os.environ.get("PATH", "") if path is None else path
    checks = []
    for binary in sorted(set(binaries)):
        found = _all_on_path(binary, path)
        if len(found) > 1:
            checks.append(
                Check(
                    Level.WARN,
                    f"PATH conflict: {binary}",
                    f"{len(found)} executables; using {found[0]} (also: {', '.join(found[1:])})",
                    "reorder PATH or remove the unwanted copy",
                )
            )
    return checks


def check_httpx_identity(run_help: Callable[[], str | None], installed: bool) -> Check | None:
    """The httpx plugins need ProjectDiscovery's Go ``httpx``; the Python ``httpx`` package
    ships a CLI with the same name that silently breaks them when it comes first on PATH."""
    if not installed:
        return None
    text = (run_help() or "").lower()
    if "projectdiscovery" in text or "current version" in text or "-silent" in text:
        return Check(Level.OK, "httpx identity", "ProjectDiscovery httpx")
    return Check(
        Level.ERROR,
        "httpx identity",
        "the 'httpx' on PATH is not ProjectDiscovery httpx (the Python httpx CLI?)",
        "put $(go env GOPATH)/bin before other PATH entries, or uninstall the Python CLI",
    )


def check_go_path(which: Callable[[str], str | None], path: str | None = None) -> Check | None:
    if not which("go"):
        return Check(
            Level.INFO,
            "Go toolchain",
            "not installed — needed only to install the ProjectDiscovery/tomnomnom tools",
        )
    gobin = os.environ.get("GOBIN") or str(
        Path(os.environ.get("GOPATH") or Path.home() / "go") / "bin"
    )
    path = os.environ.get("PATH", "") if path is None else path
    if gobin in path.split(os.pathsep):
        return Check(Level.OK, "Go bin on PATH", gobin)
    return Check(
        Level.WARN,
        "Go bin on PATH",
        f"{gobin} is not on PATH",
        f'export PATH="$PATH:{gobin}"  # add to ~/.bashrc',
    )


def check_workspace(base_dir: Path) -> Check:
    """The workspace base directory must be writable (or creatable). Nothing is created."""
    target = base_dir.expanduser().resolve()
    probe = target
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    if probe.is_dir() and os.access(probe, os.W_OK | os.X_OK):
        state = "exists" if target.exists() else f"will be created under {probe}"
        return Check(Level.OK, "Workspace directory", f"{target} ({state}, writable)")
    return Check(
        Level.ERROR,
        "Workspace directory",
        f"{target} is not writable",
        "pass --workspace-dir to a writable path or fix permissions",
    )


def check_config(load: Callable[[], object]) -> Check:
    try:
        load()
    except Exception as exc:  # pydantic ValidationError / TOML decode error
        first = str(exc).strip().splitlines()[0] if str(exc).strip() else type(exc).__name__
        return Check(
            Level.ERROR,
            "Configuration",
            f"invalid: {first}",
            "fix ~/.reconmatrix/config.toml or RECONMATRIX_* variables "
            "(see `reconmatrix config show`)",
        )
    return Check(Level.OK, "Configuration", "defaults → ~/.reconmatrix/config.toml → env load")


def check_raw_sockets(geteuid: Callable[[], int] | None = None) -> Check:
    geteuid = geteuid or getattr(os, "geteuid", None)
    if geteuid is not None and geteuid() == 0:
        return Check(Level.OK, "Raw sockets", "running as root — naabu can SYN-scan")
    return Check(
        Level.INFO,
        "Raw sockets",
        "unprivileged — naabu uses TCP connect scans (slower, still accurate)",
        "optional: sudo setcap cap_net_raw+ep $(which naabu)",
    )


# --------------------------------------------------------------------------------------
# Rendering
# --------------------------------------------------------------------------------------
_MARK = {
    Level.OK: "[green]✓ ok[/green]",
    Level.INFO: "[cyan]ℹ info[/cyan]",
    Level.WARN: "[yellow]! warn[/yellow]",
    Level.ERROR: "[red]✗ error[/red]",
}


def render_checks(console: Console, checks: list[Check]) -> None:
    table = Table(title="Environment", title_style="bold", expand=True)
    table.add_column("Check", no_wrap=True)
    table.add_column("Status", no_wrap=True)
    table.add_column("Detail", overflow="fold")
    table.add_column("Fix", overflow="fold")
    for check in checks:
        table.add_row(check.name, _MARK[check.level], check.detail, check.fix or "")
    console.print(table)
