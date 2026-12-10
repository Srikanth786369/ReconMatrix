"""Tool Output cards group fan-out sub-logs under their parent tool.

wafw00f writes one log per host and dig one per DNS record type; those sub-logs must
nest under the parent card rather than appear as standalone cards with no run status
(which the client renders as "unknown").
"""

from __future__ import annotations

from reconmatrix.reporting.generator import _split_plugin_log_name


def test_wafw00f_per_host_logs_group_under_parent() -> None:
    assert _split_plugin_log_name("wafw00f") == ("wafw00f", None)
    assert _split_plugin_log_name("wafw00f-https_www.hunter.io") == (
        "wafw00f",
        "https_www.hunter.io",
    )


def test_dig_record_type_logs_group_under_parent() -> None:
    assert _split_plugin_log_name("dig") == ("dig", None)
    assert _split_plugin_log_name("dig-mx") == ("dig", "mx")
    assert _split_plugin_log_name("dig-txt") == ("dig", "txt")


def test_hyphenated_plugin_names_are_not_split() -> None:
    # A hyphenated tool name is one plugin, not a fan-out parent+child.
    for stem in ("cloud-buckets", "cms-detection", "js-endpoints", "dnsx"):
        assert _split_plugin_log_name(stem) == (stem, None)
