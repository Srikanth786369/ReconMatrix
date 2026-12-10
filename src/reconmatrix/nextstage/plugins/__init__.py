"""Next-stage vulnerability scanner plugins."""

from __future__ import annotations

from reconmatrix.nextstage.plugin_base import VulnScanner
from reconmatrix.nextstage.plugins.cors import CorsMisconfigScanner
from reconmatrix.nextstage.plugins.dalfox import DalfoxScanner
from reconmatrix.nextstage.plugins.graphql_introspect import GraphqlIntrospectionScanner
from reconmatrix.nextstage.plugins.jwt_inspect import JwtInspectScanner
from reconmatrix.nextstage.plugins.nuclei import NucleiScanner
from reconmatrix.nextstage.plugins.open_redirect import OpenRedirectScanner
from reconmatrix.nextstage.plugins.sqlmap import SqlMapScanner


def default_scanners() -> list[VulnScanner]:
    """Everything registered by default. Order is irrelevant — the orchestrator
    runs them in ``weight`` order. Each scanner skips itself cleanly if its binary
    isn't installed or its target bucket is empty."""
    return [
        # Light built-in Python probes (weight 1-5) — fast, always available.
        CorsMisconfigScanner(),
        JwtInspectScanner(),
        OpenRedirectScanner(),
        GraphqlIntrospectionScanner(),
        # External scanners (weight 10+) — require their binary on PATH.
        NucleiScanner(),
        DalfoxScanner(),
        SqlMapScanner(),
    ]


__all__ = [
    "default_scanners",
    "CorsMisconfigScanner",
    "JwtInspectScanner",
    "OpenRedirectScanner",
    "GraphqlIntrospectionScanner",
    "NucleiScanner",
    "DalfoxScanner",
    "SqlMapScanner",
]
