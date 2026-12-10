"""Secret detection ruleset — the TruffleHog/Gitleaks/detect-secrets equivalent.

A pure, dependency-free scanner: given a blob of text (a JavaScript body, a response
header, a config file) it returns the credential-shaped strings it recognizes, each with
a type, a **masked** value (the raw secret is never surfaced), a severity, a confidence,
and a line number. This is recon signal — a lead for manual verification, never a
confirmation and never validated against the provider.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Iterable
from dataclasses import dataclass


@dataclass(slots=True)
class SecretMatch:
    secret_type: str
    value: str  # raw — used only to hash/mask; callers must not persist or display it
    masked: str
    confidence: int
    severity: str  # critical | high | medium | low
    line: int | None = None

    @property
    def value_hash(self) -> str:
        """Stable dedup key — a hash of the raw value, so the raw is never stored."""
        return hashlib.sha256(self.value.encode("utf-8", errors="replace")).hexdigest()[:32]


@dataclass(frozen=True, slots=True)
class _Rule:
    secret_type: str
    pattern: re.Pattern[str]
    severity: str
    confidence: int
    group: int = 0  # capture group holding the secret (0 = whole match)
    min_entropy: float = 0.0  # reject matches below this Shannon entropy (false positives)


# Multiline rules run over the whole text (private-key blocks span lines).
_MULTILINE_RULES: list[_Rule] = [
    _Rule(
        "Private Key (PEM)",
        re.compile(
            r"-----BEGIN (?:RSA|DSA|EC|OPENSSH|PGP)? ?PRIVATE KEY-----",
        ),
        "critical",
        95,
    ),
]

# Single-line rules run per line (cheap, and gives an exact line number).
_LINE_RULES: list[_Rule] = [
    _Rule(
        "AWS Access Key ID",
        re.compile(r"\b((?:AKIA|ASIA|AGPA|AIDA)[0-9A-Z]{16})\b"),
        "high",
        90,
        1,
    ),
    _Rule(
        "AWS Secret Access Key",
        re.compile(
            r"""(?i)aws.{0,20}?(?:secret|key).{0,5}?['"]([0-9a-zA-Z/+]{40})['"]"""
        ),
        "critical",
        80,
        1,
        4.0,
    ),
    _Rule("Google API Key", re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"), "high", 85, 1),
    _Rule("Google OAuth Token", re.compile(r"\b(ya29\.[0-9A-Za-z\-_]{20,})\b"), "high", 80, 1),
    _Rule(
        "Firebase Cloud Messaging Key",
        re.compile(r"\b(AAAA[A-Za-z0-9_\-]{7}:[A-Za-z0-9_\-]{140,})\b"),
        "high",
        85,
        1,
    ),
    _Rule(
        "Stripe Secret Key",
        re.compile(r"\b((?:sk|rk)_live_[0-9a-zA-Z]{16,})\b"),
        "critical",
        92,
        1,
    ),
    _Rule("Stripe Publishable Key", re.compile(r"\b(pk_live_[0-9a-zA-Z]{16,})\b"), "low", 60, 1),
    _Rule("Twilio Account SID", re.compile(r"\b(AC[0-9a-fA-F]{32})\b"), "medium", 70, 1),
    _Rule("Twilio API Key", re.compile(r"\b(SK[0-9a-fA-F]{32})\b"), "high", 78, 1),
    _Rule("Slack Token", re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,})\b"), "high", 88, 1),
    _Rule(
        "Slack Webhook",
        re.compile(r"(https://hooks\.slack\.com/services/[A-Za-z0-9/]+)"),
        "medium",
        80,
        1,
    ),
    _Rule(
        "Discord Bot Token",
        re.compile(r"\b([MNO][A-Za-z0-9_-]{23}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27})\b"),
        "high",
        82,
        1,
    ),
    _Rule(
        "Discord Webhook",
        re.compile(r"(https://discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+)"),
        "medium",
        80,
        1,
    ),
    _Rule(
        "GitHub Token",
        re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{36})\b"),
        "high",
        90,
        1,
    ),
    _Rule(
        "GitHub Fine-Grained PAT",
        re.compile(r"\b(github_pat_[0-9A-Za-z_]{22,})\b"),
        "high",
        90,
        1,
    ),
    _Rule("GitLab PAT", re.compile(r"\b(glpat-[0-9A-Za-z\-_]{20})\b"), "high", 88, 1),
    _Rule(
        "OpenAI API Key",
        re.compile(r"\b(sk-(?!ant-)(?:proj-)?[0-9A-Za-z_-]{20,})\b"),
        "high",
        75,
        1,
        3.5,
    ),
    _Rule("Anthropic API Key", re.compile(r"\b(sk-ant-[0-9A-Za-z_-]{20,})\b"), "high", 90, 1),
    _Rule(
        "JWT",
        re.compile(r"\b(eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,})\b"),
        "medium",
        70,
        1,
    ),
    _Rule(
        "Bearer Token",
        re.compile(r"(?i)bearer\s+([0-9A-Za-z_\-.=]{20,})"),
        "medium",
        55,
        1,
        3.5,
    ),
    _Rule(
        "MongoDB Connection String",
        re.compile(r"(mongodb(?:\+srv)?://[^:@\s]+:[^@\s]+@[^\s'\"]+)"),
        "critical",
        90,
        1,
    ),
    _Rule(
        "PostgreSQL Connection String",
        re.compile(r"(postgres(?:ql)?://[^:@\s]+:[^@\s]+@[^\s'\"]+)"),
        "critical",
        90,
        1,
    ),
    _Rule(
        "MySQL Connection String",
        re.compile(r"(mysql://[^:@\s]+:[^@\s]+@[^\s'\"]+)"),
        "critical",
        90,
        1,
    ),
    _Rule(
        "Redis Connection String",
        re.compile(r"(redis://[^:@\s]*:[^@\s]+@[^\s'\"]+)"),
        "high",
        85,
        1,
    ),
    _Rule(
        "Generic API Key",
        re.compile(
            r"""(?i)(?:api[_-]?key|apikey|secret|token|password|passwd)"""
            r"""['"]?\s*[:=]\s*['"]([0-9A-Za-z_\-]{16,})['"]"""
        ),
        "medium",
        50,
        1,
        3.2,
    ),
]


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def mask_secret(value: str) -> str:
    """Mask a secret for display: keep a short prefix (to identify the provider) and a
    2-char suffix, redact the middle, and append the length."""
    value = value.strip()
    if len(value) <= 8:
        return "•" * len(value) + f" ({len(value)})"
    prefix = value[:4]
    suffix = value[-2:]
    return f"{prefix}…{suffix} ({len(value)})"


def context_snippet(
    text: str, value: str, line: int | None, *, radius: int = 2, max_line_len: int = 240
) -> str:
    """A GitHub-style code excerpt around ``line`` for the secret viewer (item 7/8).

    The raw secret is **redacted to its masked form** inside the excerpt, so the analyst
    sees the surrounding code without the report ever persisting the real credential (the
    viewer links to the source file + line to inspect the true value at the source). Each
    line is prefixed with its number; over-long minified lines are truncated around the hit.
    """
    if line is None:
        return ""
    lines = text.splitlines()
    if not lines:
        return ""
    idx = max(0, min(line - 1, len(lines) - 1))
    start = max(0, idx - radius)
    end = min(len(lines), idx + radius + 1)
    masked = mask_secret(value)
    out: list[str] = []
    for number in range(start, end):
        content = lines[number].replace(value, masked)
        if len(content) > max_line_len:
            # Minified line — keep a window around the (masked) hit so it stays readable.
            pos = content.find(masked)
            if pos == -1:
                content = content[:max_line_len] + "…"
            else:
                lo = max(0, pos - max_line_len // 2)
                content = ("…" if lo else "") + content[lo : lo + max_line_len] + "…"
        marker = "→" if number == idx else " "
        out.append(f"{marker} {number + 1:>5}  {content}")
    return "\n".join(out)


def scan_secrets(text: str, *, max_matches: int = 200) -> list[SecretMatch]:
    """Scan ``text`` and return recognized secrets (deduplicated by type+value)."""
    results: list[SecretMatch] = []
    seen: set[tuple[str, str]] = set()

    def _add(rule: _Rule, value: str, line: int | None) -> None:
        value = value.strip()
        if not value or (rule.min_entropy and _shannon_entropy(value) < rule.min_entropy):
            return
        key = (rule.secret_type, value)
        if key in seen:
            return
        seen.add(key)
        results.append(
            SecretMatch(
                secret_type=rule.secret_type,
                value=value,
                masked=mask_secret(value),
                confidence=rule.confidence,
                severity=rule.severity,
                line=line,
            )
        )

    for rule in _MULTILINE_RULES:
        for match in rule.pattern.finditer(text):
            _add(rule, match.group(rule.group), text.count("\n", 0, match.start()) + 1)
            if len(results) >= max_matches:
                return results

    for line_number, line_text in enumerate(text.splitlines(), start=1):
        for rule in _LINE_RULES:
            for match in rule.pattern.finditer(line_text):
                _add(rule, match.group(rule.group), line_number)
                if len(results) >= max_matches:
                    return results
    return results


def scan_many(
    sources: Iterable[tuple[str, str]], *, max_matches: int = 200
) -> list[tuple[str, SecretMatch]]:
    """Scan several (source_label, text) blobs, returning (source, match) pairs."""
    out: list[tuple[str, SecretMatch]] = []
    for source, text in sources:
        for match in scan_secrets(text, max_matches=max_matches):
            out.append((source, match))
            if len(out) >= max_matches:
                return out
    return out
