"""Turn user-supplied scope input (CLI arguments, a comma-separated list, or a scope file)
into validated, classified entries — domains and IP/CIDR ranges — with per-entry errors
collected rather than aborting the whole batch on the first bad line.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from reconmatrix.core.domain.target import classify_scope_entry
from reconmatrix.core.exceptions import ScopeError


@dataclass(slots=True)
class ScopeEntry:
    raw: str
    kind: str  # "domain" | "ip"
    value: str  # normalized apex, or canonical CIDR


@dataclass(slots=True)
class ParsedScope:
    entries: list[ScopeEntry] = field(default_factory=list)
    errors: list[tuple[str, str]] = field(default_factory=list)  # (raw, message)

    @property
    def domains(self) -> list[str]:
        return [e.value for e in self.entries if e.kind == "domain"]

    @property
    def ip_ranges(self) -> list[str]:
        return [e.value for e in self.entries if e.kind == "ip"]

    @property
    def values(self) -> list[str]:
        return [e.value for e in self.entries]


def _iter_tokens(raw: str) -> list[str]:
    """Split a free-text answer on commas and whitespace, dropping ``#`` comments."""
    body = raw.split("#", 1)[0]
    return [t for chunk in body.replace(",", " ").split() for t in (chunk.strip(),) if t]


def parse_entries(raw_values: list[str]) -> ParsedScope:
    """Validate and classify a list of raw scope tokens (each may itself be a comma/space
    list). Duplicates are collapsed on their canonical value; invalid tokens are collected
    in ``errors`` so one bad entry never discards the valid ones."""
    parsed = ParsedScope()
    seen: set[str] = set()
    for raw in raw_values:
        for token in _iter_tokens(raw):
            try:
                kind, value = classify_scope_entry(token)
            except ScopeError as exc:
                parsed.errors.append((token, str(exc)))
                continue
            if value in seen:
                continue
            seen.add(value)
            parsed.entries.append(ScopeEntry(raw=token, kind=kind, value=value))
    return parsed


def parse_scope_file(path: Path) -> ParsedScope:
    """Parse a scope file — **one entry per line**, ``#`` comments and blank lines allowed.
    Each line is a single entry (not word-split), so a malformed line is one error, not
    several. Raises :class:`ScopeError` only when the file is missing or has no valid entry;
    individual bad lines are reported in ``ParsedScope.errors``."""
    if not path.is_file():
        raise ScopeError(f"scope file not found: {path}")
    parsed = ParsedScope()
    seen: set[str] = set()
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        entry = raw_line.split("#", 1)[0].strip()
        if not entry:
            continue
        try:
            kind, value = classify_scope_entry(entry)
        except ScopeError as exc:
            parsed.errors.append((entry, str(exc)))
            continue
        if value in seen:
            continue
        seen.add(value)
        parsed.entries.append(ScopeEntry(raw=entry, kind=kind, value=value))
    if not parsed.entries:
        detail = f" ({parsed.errors[0][1]})" if parsed.errors else ""
        raise ScopeError(f"scope file {path} has no valid domain or IP entries{detail}")
    return parsed
