"""Per-dimension risk engine — Secrets/Sensitive-Files/Cloud/Authentication/Technology
sub-scores + overall exposure score and posture."""

from __future__ import annotations

from reconmatrix.reporting.aggregations import risk_dimensions


def _by_name(result: dict) -> dict[str, dict]:
    return {d["name"]: d for d in result["dimensions"]}


def test_empty_is_minimal() -> None:
    result = risk_dimensions(findings=[])
    assert result["exposure_score"] == 0
    assert result["posture"] == "Minimal"
    assert all(d["score"] == 0 and d["level"] == "None" for d in result["dimensions"])


def test_dimensions_reflect_exposures() -> None:
    result = risk_dimensions(
        findings=[
            {"finding_type": "env_exposure", "evidence": "https://x/.env"},
            {"finding_type": "database_console", "evidence": "https://x/adminer"},
        ],
        secrets=[{"severity": "critical"}, {"severity": "high"}],
        takeover=[],
        cloud={"public_bucket_count": 1, "bucket_count": 3},
        security_summary={"missing": [{"label": "hsts", "count": 5}]},
        classified_urls={"admin": ["https://x/admin"], "login": ["https://x/login"]},
        technologies=[{"name": "nginx"}, {"name": "php"}],
    )
    dims = _by_name(result)

    assert dims["Secrets"]["score"] > 0
    assert dims["Sensitive Files"]["score"] > 0  # the env_exposure
    assert dims["Cloud"]["score"] >= 30  # a public bucket
    assert dims["Authentication"]["count"] == 2  # admin + login categories
    assert dims["Technology"]["count"] == 2
    assert result["exposure_score"] > 0
    assert result["posture"] in {"Severe", "Elevated", "Moderate", "Low"}


def test_levels_band_correctly() -> None:
    # Two critical secrets should push the Secrets dimension into a high band.
    result = risk_dimensions(
        findings=[], secrets=[{"severity": "critical"}, {"severity": "critical"}]
    )
    secrets = _by_name(result)["Secrets"]
    assert secrets["level"] in {"High", "Critical"}
