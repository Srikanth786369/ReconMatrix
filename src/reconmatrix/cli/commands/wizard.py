"""``reconmatrix wizard`` — interactive startup wizard (banner, dependency check, guided
target/scope/mode/module/exclusion selection, a rough duration estimate, and a plan
confirmation) that then launches a scan.

The non-interactive path remains ``reconmatrix scan <target> [--mode ...]``; this command
is the guided alternative. All decision logic (scope resolution, module/exclusion
parsing, duration estimation) is factored into pure helpers so it stays unit-testable
independently of the interactive prompt flow.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable
from pathlib import Path

import typer
from rich.console import Console

from reconmatrix import preferences as prefs_module
from reconmatrix.application.plugins.registry import PluginRegistry
from reconmatrix.application.plugins.state import PluginState
from reconmatrix.application.services.scope_parsing import parse_entries
from reconmatrix.application.services.target_hints import unknown_suffix_hint
from reconmatrix.bootstrap import build_default_registry
from reconmatrix.cli.banner import render_banner
from reconmatrix.cli.commands.scan import _execute_multi, execute_scan
from reconmatrix.cli.doctor import gather_key_statuses, gather_tool_statuses, render_doctor
from reconmatrix.core.domain.target import normalize_target
from reconmatrix.core.enums import ScanMode
from reconmatrix.core.exceptions import ScopeError
from reconmatrix.infrastructure.config.scan_config import ScanConfig
from reconmatrix.infrastructure.config.settings import Settings

console = Console()


# Rough per-plugin wall-clock factor by mode — FAST shortens timeouts, DEEP lengthens
# them (mirrors modes.py). Used only for a *ballpark* duration shown before confirmation;
# actual time depends on the target's size and network, so the estimate is labelled rough.
_MODE_ETA_FACTOR = {
    ScanMode.FAST: 0.6,
    ScanMode.NORMAL: 1.0,
    ScanMode.DEEP: 2.5,
    ScanMode.AGGRESSIVE: 4.0,
}


def resolve_target(scope_choice: int, value: str) -> str:
    """Map a scope selection + raw input to the single target string the pipeline scans.

    The pipeline is rooted on one apex domain, so multi-domain/CIDR/scope-file inputs are
    reduced to their first usable entry (the caller warns about the rest); domain and
    wildcard are the fully-supported forms.
    """
    value = value.strip()
    if scope_choice == 2:  # wildcard
        return "*." + value.removeprefix("*.")
    if scope_choice == 3:  # multiple domains — take the first
        first = next((part.strip() for part in value.split(",") if part.strip()), value)
        return first
    # 1 domain, 4 CIDR, 5 scope-file (already resolved to a line by the caller)
    return value


def _split_list(raw: str) -> list[str]:
    """Split a comma/whitespace-separated free-text answer into de-duplicated tokens,
    order preserved. Shared by the module and exclusion prompts."""
    tokens: list[str] = []
    for chunk in raw.replace(",", " ").split():
        token = chunk.strip()
        if token and token not in tokens:
            tokens.append(token)
    return tokens


def parse_exclusions(raw: str) -> list[str]:
    """Parse the exclusions answer into a list of glob host patterns (e.g.
    ``*.internal.example.com``). Empty input → no exclusions."""
    return _split_list(raw)


def resolve_disabled(
    all_names: Iterable[str], raw: str, base_disabled: Iterable[str] = ()
) -> tuple[set[str], list[str]]:
    """Combine the persisted disabled set with the wizard's "disable for this run" answer.

    Returns ``(disabled, unknown)`` — ``disabled`` is what to pass to the scan, ``unknown``
    are answer tokens that match no known plugin (reported to the user, never silently
    treated as a disable so a typo can't quietly leave a module running/expected)."""
    known = set(all_names)
    disabled = {name for name in base_disabled if name in known}
    unknown: list[str] = []
    for name in _split_list(raw):
        if name in known:
            disabled.add(name)
        else:
            unknown.append(name)
    return disabled, unknown


def estimate_duration_range(mode: ScanMode, plugin_count: int) -> tuple[int, int]:
    """A rough (low, high) wall-clock estimate in seconds for ``plugin_count`` enabled
    modules at ``mode``. Deliberately wide — it is a ballpark to set expectations, not a
    promise; real time is dominated by target size and network latency."""
    factor = _MODE_ETA_FACTOR.get(mode, 1.0)
    count = max(1, plugin_count)
    return int(count * 6 * factor), int(count * 22 * factor)


def format_duration_estimate(low: int, high: int) -> str:
    """Human ``~Ns–M min`` range from a (low, high) seconds estimate."""

    def fmt(seconds: int) -> str:
        return f"{seconds}s" if seconds < 90 else f"{round(seconds / 60)} min"

    return f"~{fmt(low)}–{fmt(high)}"


def enabled_module_count(all_names: Iterable[str], disabled: Iterable[str]) -> int:
    """How many known modules remain enabled given the disabled set."""
    known = set(all_names)
    return len(known) - len(known & set(disabled))


def _module_stage_summary(registry: PluginRegistry) -> str:
    """Compact ``stage (n) · stage (n)`` overview of the registered modules by stage."""
    counts: Counter[str] = Counter(p.stage.value for p in registry.all_plugins())
    return " · ".join(f"{stage} ({n})" for stage, n in sorted(counts.items()))


_SCOPE_MENU = "  1 Domain   2 Wildcard   3 Multiple domains   4 Scope file"
# "5" was the scope-file number when the menu also listed CIDR (never supported by the
# domain-rooted pipeline); still accepted so muscle memory keeps working.
_SCOPE_CHOICES = {"1": 1, "2": 2, "3": 3, "4": 5, "5": 5}
_PROFILE_BY_ANSWER = {
    "1": ScanMode.FAST,
    "fast": ScanMode.FAST,
    "2": ScanMode.NORMAL,
    "normal": ScanMode.NORMAL,
    "3": ScanMode.DEEP,
    "deep": ScanMode.DEEP,
    "4": ScanMode.AGGRESSIVE,
    "aggressive": ScanMode.AGGRESSIVE,
}


def parse_scope_answer(raw: str) -> tuple[int, str | None]:
    """Interpret the first wizard answer, which may be a menu number *or* the target itself.

    Root cause of ``Error: 'instore.co.in1' is not a valid integer``: this prompt used to be
    an int-typed prompt, so typing the domain first (the natural thing to do) hit Click's
    integer converter. Returns ``(scope_choice, target_or_None)``; a typed target also picks
    its scope type (``*.x`` → wildcard, ``a,b`` → multiple). Raises :class:`ScopeError` for
    an out-of-range number instead of silently treating it as "domain".
    """
    answer = raw.strip()
    if answer in _SCOPE_CHOICES:
        return _SCOPE_CHOICES[answer], None
    if answer.isdigit():
        raise ScopeError(f"{answer} is not a scope type — choose 1-4, or type the domain")
    if "," in answer:
        return 3, answer
    if answer.startswith("*."):
        return 2, answer
    return 1, answer


def parse_profile_answer(raw: str) -> ScanMode:
    """``1``/``2``/``3`` or ``fast``/``normal``/``deep`` (any case)."""
    mode = _PROFILE_BY_ANSWER.get(raw.strip().lower())
    if mode is None:
        raise ScopeError(f"{raw.strip()!r} is not a profile — choose 1-3 or fast/normal/deep")
    return mode


def _ask[T](question: str, parse: Callable[[str], T], default: str | None = None) -> T:
    """Prompt as free text and re-ask with the parser's message until the answer is valid —
    never a raw Click type error or a traceback."""
    while True:
        raw = typer.prompt(question, default=default, show_default=default is not None)
        try:
            return parse(str(raw))
        except ScopeError as exc:
            console.print(f"[red]✗[/red] {exc}")


def _confirm_target(value: str) -> str:
    """Validate a (single, resolved) target, show an advisory typo hint (``instore.co.in1``
    → did you mean ``instore.co.in``?) and let the user take the suggestion. Raises
    :class:`ScopeError` for an invalid target."""
    domain = normalize_target(value)
    hint = unknown_suffix_hint(domain)
    if hint:
        console.print(f"[yellow]warning[/yellow] {hint}")
        _, _, suggestion = hint.partition("did you mean ")
        suggestion = suggestion.rstrip("?")
        if suggestion and typer.confirm(f"Use {suggestion} instead?", default=True):
            return ("*." if value.strip().startswith("*.") else "") + suggestion
    return value


def _read_scope_file(path: Path) -> list[str]:
    if not path.is_file():
        raise ScopeError(f"scope file not found: {path}")
    entries: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        try:
            normalize_target(line)
        except ScopeError as exc:
            console.print(f"[yellow]skipped[/yellow] {exc}")
            continue
        entries.append(line)
    if not entries:
        raise ScopeError(f"scope file {path} has no valid domain entries")
    return entries


def _prompt_scope(prefilled_target: str | None = None) -> tuple[int, str, list[str]]:
    """Return ``(scope_choice, primary_target, all_targets)``. ``all_targets`` holds every
    target to scan: one element for a single domain/wildcard, or every entry for a scope
    file / comma-separated list (each scanned as its own isolated unit)."""
    console.print("[bold]Scope[/bold]")
    console.print(_SCOPE_MENU)
    console.print("  [dim]…or just type the domain (example.com / *.example.com)[/dim]")
    choice, typed = _ask("Scope type or target", parse_scope_answer, default="1")
    if choice == 5:
        lines = _ask("Scope file path", lambda raw: _read_scope_file(Path(raw.strip())))
        if len(lines) > 1:
            console.print(
                f"[yellow]note[/yellow] {len(lines)} entries — all will be scanned, "
                "one scan per domain."
            )
        # Entries are already validated by _read_scope_file, so no per-entry confirm.
        return 1, lines[0], lines
    # When a target was passed on the command line (``reconmatrix scan example.com``) it is
    # pre-filled here — the user still chooses scope, but doesn't retype the target (item 2).
    if typed:
        value = typed
    elif prefilled_target:
        console.print(f"  [dim]target[/dim] [cyan]{prefilled_target}[/cyan] [dim](from CLI)[/dim]")
        value = prefilled_target
    else:
        value = _ask("Target domain", _validated_entry)
    if choice == 3:
        parts = _split_list(value)
        if len(parts) > 1:
            console.print(
                f"[yellow]note[/yellow] {len(parts)} domains — all will be scanned, "
                "one scan per domain."
            )
            return 3, parts[0], parts
        value = parts[0] if parts else value
    while True:
        try:
            resolved = _confirm_target(resolve_target(choice, value))
            return choice, resolved, [resolved]
        except ScopeError as exc:
            console.print(f"[red]✗[/red] {exc}")
            value = _ask("Target domain", _validated_entry)


def _validated_entry(raw: str) -> str:
    """Prompt parser for a typed target: raises ScopeError (re-ask) when its first entry is
    not a valid domain."""
    normalize_target(raw.split(",")[0])
    return raw.strip()


def run_scope_wizard(
    prefilled_target: str | None = None,
    *,
    save_config: str | None = None,
) -> None:
    """The unified interactive **Scope Wizard** — the single guided setup shared by
    ``reconmatrix scan`` (interactive by default in a terminal) and the deprecated
    ``reconmatrix wizard`` alias.

    Fast startup (item 3): every question is asked *first*; the tool/API/environment
    pre-flight runs only **after** the user presses Start, immediately before the scan —
    so the user is never made to wait through dependency probing just to type a target."""
    registry = build_default_registry()
    render_banner(console)
    # Preferences loaded once; they seed every prompt's default. ``skip_prompts=true``
    # bypasses the questions entirely and uses the stored values.
    prefs = prefs_module.load().recon
    skip = prefs.skip_prompts
    if skip:
        console.print(
            "[dim]Scope Wizard — preferences set to skip prompts; using saved defaults.[/dim]"
        )
    else:
        console.print("[dim]Scope Wizard — answer a few questions, then Start. "
                      "(defaults come from ~/.reconmatrix/preferences.toml)[/dim]")

    # --- Questions first (no tool/API probing yet) --------------------------------------
    scope_choice, target, all_targets = _prompt_scope(prefilled_target)
    multi = len(all_targets) > 1

    # Map stored profile name to the "1/2/3/4" wizard shorthand so the existing
    # parser handles it; aggressive is new and maps to "4".
    profile_to_answer = {"fast": "1", "normal": "2", "deep": "3", "aggressive": "4"}
    default_profile = profile_to_answer.get(prefs.profile, "2")
    if skip:
        mode = parse_profile_answer(default_profile)
    else:
        console.print("\n[bold]Scan profile[/bold]  1 Fast   2 Normal   3 Deep   4 Aggressive")
        mode = _ask("Profile", parse_profile_answer, default=default_profile)

    workspace = (
        prefs.output_dir if skip
        else typer.prompt("Output directory", default=prefs.output_dir)
    )
    wpscan_enum = (
        prefs.wpscan_enum if skip
        else typer.confirm(
            "Enable WordPress enumeration (--wpscan-enum, enumeration only)?",
            default=prefs.wpscan_enum,
        )
    )

    # --- Modules: show the enabled/total split and let the user disable some this run ----
    all_names = sorted(p.name for p in registry.all_plugins())
    base_disabled = PluginState.load().disabled
    console.print(
        f"\n[bold]Modules[/bold]  {enabled_module_count(all_names, base_disabled)} "
        f"of {len(all_names)} enabled"
    )
    console.print(f"  [dim]{_module_stage_summary(registry)}[/dim]")
    default_disabled = ",".join(prefs.disabled_modules)
    disable_raw = (
        default_disabled if skip
        else typer.prompt(
            "Disable modules for this run (comma-separated names, blank = keep all)",
            default=default_disabled,
        )
    )
    disabled, unknown = resolve_disabled(all_names, disable_raw, base_disabled)
    if unknown:
        console.print(f"[yellow]note[/yellow] unknown module(s) ignored: {', '.join(unknown)}")

    # --- Exclusions: glob host patterns that must never be scanned even if discovered ----
    default_exclusions = ",".join(prefs.exclusions)
    exclusions = parse_exclusions(
        default_exclusions if skip
        else typer.prompt(
            "Exclude hosts (glob patterns, comma-separated, blank = none)",
            default=default_exclusions,
        )
    )

    # --- Rate limit / threads (0 = tool defaults / auto) --------------------------------
    rate_limit = (
        prefs.rate_limit if skip
        else typer.prompt(
            "Rate limit (requests/sec for content discovery, 0 = tool default)",
            default=prefs.rate_limit, type=int,
        )
    )
    threads = (
        prefs.threads if skip
        else typer.prompt(
            "Threads for content discovery (0 = tool default)",
            default=prefs.threads, type=int,
        )
    )

    # --- Plan preview + rough duration, then confirm ------------------------------------
    enabled_count = enabled_module_count(all_names, disabled)
    disabled_count = len(disabled)
    low, high = estimate_duration_range(mode, enabled_count)
    if multi:
        # One scan per domain runs sequentially, so the rough total scales with the count.
        low *= len(all_targets)
        high *= len(all_targets)
    plan = [
        (
            "Target",
            f"{len(all_targets)} domains  ({all_targets[0]}, …)" if multi else target,
        ),
        (
            "Scope",
            f"{len(all_targets)} domains — one scan each" if multi
            else "wildcard (apex + subdomains)" if scope_choice == 2
            else "single host (apex only, no subdomain enum)",
        ),
        ("Profile", mode.value),
        (
            "Modules",
            f"{enabled_count} enabled" + (f", {disabled_count} disabled" if disabled_count else ""),
        ),
        ("Exclusions", ", ".join(exclusions) if exclusions else "none"),
        ("Rate limit", f"{rate_limit}/s" if rate_limit > 0 else "tool default"),
        ("Threads", str(threads) if threads > 0 else "tool default"),
        ("Output", workspace),
        ("WordPress enum", "on" if wpscan_enum else "off"),
        ("Est. duration", format_duration_estimate(low, high)),
    ]
    console.print("\n[bold]Scan plan[/bold]")
    for label, value in plan:
        suffix = "  [dim](rough)[/dim]" if label == "Est. duration" else ""
        console.print(f"  [dim]{label:<15}[/dim] [cyan]{value}[/cyan]{suffix}")

    if not skip and not typer.confirm("\nStart scan?", default=True):
        console.print("[yellow]Aborted.[/yellow]")
        raise typer.Exit()

    if save_config:
        scan_config = ScanConfig(
            # The non-interactive runner parses a comma list back into one unit per domain.
            target=",".join(all_targets) if multi else target,
            excluded=exclusions,
            mode=mode,
            workspace_dir=workspace,
            rate_limit=rate_limit or None,
            threads=threads or None,
            wpscan_enum=wpscan_enum,
            disabled_plugins=sorted(disabled),
        )
        out = Path(save_config)
        is_yaml = out.suffix.lower() in (".yaml", ".yml")
        out.write_text(scan_config.to_yaml() if is_yaml else scan_config.to_json())
        console.print(
            f"[green]Config saved[/green] to {out} — re-run: reconmatrix scan --config {out}"
        )

    # --- Deferred pre-flight (runs only AFTER Start — item 3) ----------------------------
    console.print("\n[dim]Pre-flight: checking tools & API keys…[/dim]")
    render_doctor(console, gather_tool_statuses(registry), gather_key_statuses(Settings()))

    settings = Settings(workspace_base_dir=Path(workspace), scan_mode=mode)
    if wpscan_enum:
        settings.cms.wpscan_enum = True
    if rate_limit and rate_limit > 0:
        settings.feroxbuster.rate_limit = rate_limit
    if threads and threads > 0:
        settings.feroxbuster.threads = threads
    if multi:
        # Every domain runs as its own isolated scan unit (own workspace), with a combined
        # index written at the end — the same path the non-interactive --scope-file uses.
        parsed = parse_entries(all_targets)
        _execute_multi(
            parsed,
            settings,
            excluded_patterns=exclusions or None,
            disabled_plugins=disabled,
            force=False,
        )
    else:
        execute_scan(
            target,
            settings,
            excluded_patterns=exclusions or None,
            disabled_plugins=disabled,
        )


def wizard(
    save_config: str | None = typer.Option(
        None,
        "--save-config",
        help="Write the chosen setup to a JSON/YAML config file (reproducible, re-run with "
        "`reconmatrix scan --config <file>`).",
    ),
) -> None:
    """[Deprecated] Guided interactive scan setup. ``reconmatrix scan`` is now interactive by
    default (it launches this same Scope Wizard); this alias is kept for backward
    compatibility and simply runs it."""
    console.print(
        "[yellow]note[/yellow] `reconmatrix wizard` is deprecated — `reconmatrix scan` is now "
        "interactive by default. Launching the Scope Wizard…\n"
    )
    run_scope_wizard(None, save_config=save_config)
