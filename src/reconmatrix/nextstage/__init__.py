"""ReconMatrix Next-Stage — vulnerability scanning on the recon handoff.

Consumes ``next-stage/recon_export.json`` and the pre-bucketed target text files produced
by a finished ReconMatrix scan, and runs scoped, rate-aware vulnerability scanners
(nuclei, sqlmap, dalfox + a set of built-in Python probes) against them.

Strictly scope-gated: every target is re-checked against the exported scope before any
request leaves this process. Nothing here evades rate limits or WAF blocks — it reuses
the recon side's :class:`RateGovernor` so a 429 teaches every plugin, every host, to
back off.
"""

from __future__ import annotations

__all__ = ["package_version"]


def package_version() -> str:
    from reconmatrix import package_version as _recon_version

    return _recon_version()
