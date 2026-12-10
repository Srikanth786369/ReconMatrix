"""Dependency & API-key health check — the pre-flight the wizard shows and the ``doctor``
command reports.

Enumerates the recon toolchain ReconMatrix can use (binaries required by registered plugins
plus other well-known recon tools it integrates or plans to), reporting installed/missing
and best-effort version, and which optional API keys are configured. Pure gathering logic
(``which``/``version`` are injectable) is separated from Rich rendering so it's testable.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess  # noqa: S404 - used only to read a tool's --version for diagnostics
from collections.abc import Callable
from dataclasses import dataclass, field

from rich.console import Console
from rich.table import Table

from reconmatrix.application.plugins.registry import PluginRegistry
from reconmatrix.infrastructure.config.settings import Settings

# Curated recon toolchain: (binary, display name, category). Superset of the binaries the
# current plugins require — also lists tools slated for upcoming plugins so operators can
# install them ahead of time.
KNOWN_TOOLS: tuple[tuple[str, str, str], ...] = (
    ("subfinder", "Subfinder", "subdomain"),
    ("assetfinder", "Assetfinder", "subdomain"),
    ("findomain", "Findomain", "subdomain"),
    ("amass", "Amass", "subdomain"),
    ("dnsx", "dnsx", "dns"),
    ("dig", "dig", "dns"),
    ("whois", "whois", "whois"),
    ("httpx", "httpx", "http"),
    ("naabu", "Naabu", "ports"),
    ("nmap", "Nmap", "services"),
    ("rustscan", "RustScan", "ports"),
    ("masscan", "Masscan", "ports"),
    ("whatweb", "WhatWeb", "tech"),
    ("wafw00f", "wafw00f", "waf"),
    ("katana", "Katana", "urls"),
    ("gau", "gau", "urls"),
    ("waybackurls", "waybackurls", "urls"),
    ("waymore", "waymore", "urls"),
    ("feroxbuster", "Feroxbuster", "content"),
    ("gowitness", "gowitness", "screenshots"),
    ("linkfinder", "LinkFinder", "javascript"),
    ("secretfinder", "SecretFinder", "secrets"),
    ("trufflehog", "TruffleHog", "secrets"),
    ("gitleaks", "Gitleaks", "secrets"),
    ("wpscan", "WPScan", "cms"),
)

_DEFAULT_VERSION_FLAGS = ("--version", "-version", "version")
_VERSION_TOKEN = re.compile(r"v?\d+\.\d+(?:\.\d+)?")

# Per-tool version invocation. Recon tools disagree wildly on how to ask for a version, and
# running the *wrong* flag makes some of them try to actually run (e.g. ``waymore -v`` is
# "verbose", so it starts and prints "You need to provide an input"). This map pins each
# tool to the flag(s) it officially supports. An **empty tuple** means the tool has no
# reliable version flag — we then report it as installed *without* a version rather than
# risk executing it incorrectly. Tools not listed fall back to ``_DEFAULT_VERSION_FLAGS``.
VERSION_FLAGS_BY_TOOL: dict[str, tuple[str, ...]] = {
    # ProjectDiscovery Go tools: -version
    "subfinder": ("-version",),
    "httpx": ("-version",),
    "dnsx": ("-version",),
    "naabu": ("-version",),
    "katana": ("-version",),
    "amass": ("-version",),
    # Other Go/Rust/system tools
    "gau": ("--version",),
    "findomain": ("--version",),
    "feroxbuster": ("--version",),
    "trufflehog": ("--version",),
    "gitleaks": ("version",),
    "gowitness": ("version",),
    "webanalyze": ("--version",),
    "rustscan": ("--version",),
    "nmap": ("--version",),
    "masscan": ("--version",),
    "whatweb": ("--version",),
    "wafw00f": ("--version",),
    "wpscan": ("--version",),
    "whois": ("--version",),
    "dig": ("-v",),
    # waymore prints its version (or nothing) on --version and never blocks on input there.
    "waymore": ("--version",),
    # Tools with no dependable version flag — do NOT execute them with guessed flags.
    "waybackurls": (),
    "assetfinder": (),
    "linkfinder": (),
    "secretfinder": (),
}

# Best-effort install commands for ``reconmatrix doctor --fix``. Recon tools ship many
# ways; these are the canonical upstream install lines. ``doctor --fix`` prints them for
# missing tools — it never runs anything itself (installing software is the user's call).
INSTALL_HINTS: dict[str, str] = {
    "subfinder": "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
    "httpx": "go install github.com/projectdiscovery/httpx/cmd/httpx@latest",
    "dnsx": "go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest",
    "naabu": "go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest",
    "katana": "go install github.com/projectdiscovery/katana/cmd/katana@latest",
    "assetfinder": "go install github.com/tomnomnom/assetfinder@latest",
    "gau": "go install github.com/lc/gau/v2/cmd/gau@latest",
    "waybackurls": "go install github.com/tomnomnom/waybackurls@latest",
    "gowitness": "go install github.com/sensepost/gowitness@latest",
    "amass": "go install github.com/owasp-amass/amass/v4/...@master",
    "findomain": (
        "curl -L https://github.com/findomain/findomain/releases/latest/download/"
        "findomain-linux -o findomain"
    ),
    "nmap": "sudo apt install nmap",
    "whois": "sudo apt install whois",
    "dig": "sudo apt install dnsutils",
    "masscan": "sudo apt install masscan",
    "whatweb": "sudo apt install whatweb",
    "wafw00f": "pipx install wafw00f",
    "waymore": "pipx install waymore",
    "feroxbuster": "sudo apt install feroxbuster",
    "tesseract": "sudo apt install tesseract-ocr",
    "rustscan": "cargo install rustscan",
    "trufflehog": "go install github.com/trufflesecurity/trufflehog/v3@latest",
    "gitleaks": "go install github.com/gitleaks/gitleaks/v8@latest",
    "webanalyze": "go install github.com/rverton/webanalyze/cmd/webanalyze@latest",
    "wpscan": "gem install wpscan",
    "linkfinder": "pipx install linkfinder",
    "secretfinder": "pipx install SecretFinder",
}


def install_hint(binary: str) -> str | None:
    return INSTALL_HINTS.get(binary)


@dataclass(frozen=True, slots=True)
class ToolStatus:
    binary: str
    display: str
    category: str
    installed: bool
    version: str | None
    used_by: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class KeyStatus:
    name: str
    env_var: str
    configured: bool


def _tool_version(binary: str) -> str | None:
    """Best-effort version read using the tool's *officially supported* version flag(s).

    Design choices that fix the old flaky detection (item 4):

    * The flag(s) come from ``VERSION_FLAGS_BY_TOOL`` — a tool is never invoked with a flag
      it doesn't support, so ``waymore`` isn't accidentally *run* (and left printing "You
      need to provide an input"). An empty flag list means "no reliable version flag" → we
      return ``None`` without executing the tool at all.
    * ``stdin`` is closed (``DEVNULL``) so a tool that would otherwise read from a pipe can't
      hang the probe.
    * A result is accepted only when it contains an actual ``vX.Y.Z`` version token; a usage
      banner or error text is never mistaken for a version (returns ``None`` instead).
    """
    flags = VERSION_FLAGS_BY_TOOL.get(binary, _DEFAULT_VERSION_FLAGS)
    for flag in flags:
        try:
            completed = subprocess.run(  # noqa: S603 - binary from a curated allowlist
                [binary, flag],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if completed.returncode != 0:
            continue
        # Some tools print the version to stderr (subfinder) and some to stdout (gau) — scan
        # both, but only trust a genuine version token, never a usage/error banner.
        combined = f"{completed.stdout}\n{completed.stderr}"
        token = _VERSION_TOKEN.search(combined)
        if token:
            return token.group(0)
    return None


def gather_tool_statuses(
    registry: PluginRegistry,
    which: Callable[[str], str | None] = shutil.which,
    version: Callable[[str], str | None] = _tool_version,
) -> list[ToolStatus]:
    """Report install/version status for the whole known toolchain plus any plugin binary
    not already in it."""
    used_by: dict[str, list[str]] = {}
    for plugin in registry.all_plugins():
        if plugin.requires_binary:
            used_by.setdefault(plugin.requires_binary, []).append(plugin.name)
        for binary in plugin.optional_binaries:
            used_by.setdefault(binary, []).append(f"{plugin.name} (optional)")

    known_binaries = {binary for binary, _, _ in KNOWN_TOOLS}
    entries: list[tuple[str, str, str]] = list(KNOWN_TOOLS)
    for binary in sorted(used_by):
        if binary not in known_binaries:
            entries.append((binary, binary, "plugin"))

    statuses: list[ToolStatus] = []
    for binary, display, category in entries:
        installed = which(binary) is not None
        statuses.append(
            ToolStatus(
                binary=binary,
                display=display,
                category=category,
                installed=installed,
                version=version(binary) if installed else None,
                used_by=sorted(used_by.get(binary, [])),
            )
        )
    statuses.sort(key=lambda s: (s.category, s.display.lower()))
    return statuses


def gather_key_statuses(settings: Settings) -> list[KeyStatus]:
    keys = settings.api_keys
    github = keys.github_token or os.environ.get("GITHUB_TOKEN")
    specs: tuple[tuple[str, str, str | None], ...] = (
        ("SecurityTrails API", "RECONMATRIX_API_KEYS__SECURITYTRAILS_KEY", keys.securitytrails_key),
        ("Shodan API", "RECONMATRIX_API_KEYS__SHODAN_KEY", keys.shodan_key),
        ("VirusTotal API", "RECONMATRIX_API_KEYS__VIRUSTOTAL_KEY", keys.virustotal_key),
        ("Censys ID", "RECONMATRIX_API_KEYS__CENSYS_ID", keys.censys_id),
        ("GitHub Token", "GITHUB_TOKEN", github),
    )
    return [KeyStatus(name=name, env_var=env, configured=bool(value)) for name, env, value in specs]


def render_doctor(
    console: Console, tool_statuses: list[ToolStatus], key_statuses: list[KeyStatus]
) -> None:
    tools = Table(title="Recon tools", title_style="bold", expand=True)
    tools.add_column("Tool")
    tools.add_column("Category")
    tools.add_column("Status")
    tools.add_column("Version", overflow="fold")
    tools.add_column("Used by", overflow="fold")
    for status in tool_statuses:
        if status.installed:
            mark = "[green]✓ installed[/green]"
        elif status.used_by:
            mark = "[yellow]✗ missing[/yellow]"  # its plugin is skipped
        else:
            mark = "[dim]– optional extra[/dim]"  # no plugin runs it
        tools.add_row(
            status.display,
            status.category,
            mark,
            status.version or "-",
            ", ".join(status.used_by) or "[dim]not used by any plugin[/dim]",
        )
    console.print(tools)

    keys = Table(title="API keys (all optional)", title_style="bold", expand=True)
    keys.add_column("Provider")
    keys.add_column("Status")
    keys.add_column("Env var", overflow="fold")
    for key in key_statuses:
        mark = "[green]✓ set[/green]" if key.configured else "[dim]not set[/dim]"
        keys.add_row(key.name, mark, key.env_var)
    console.print(keys)


def installed_count(tool_statuses: list[ToolStatus]) -> tuple[int, int]:
    installed = sum(1 for status in tool_statuses if status.installed)
    return installed, len(tool_statuses)
