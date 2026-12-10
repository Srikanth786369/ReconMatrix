"""The pipeline stage DAG (see docs/ARCHITECTURE.md section 6).

Dependencies are on *data* another stage produces, never on another plugin directly —
a stage with zero registered plugins is a trivial no-op that doesn't block anything
downstream, which is what lets the vertical slice (subdomain enum -> DNS resolution ->
live hosts) run today while the rest of the DAG is filled in with plugins later without
touching the orchestrator.
"""

from __future__ import annotations

from reconmatrix.core.enums import PipelineStage

STAGE_DEPENDENCIES: dict[PipelineStage, set[PipelineStage]] = {
    PipelineStage.SCOPE: set(),
    # Seeds IP records from explicitly-authorized IP/CIDR scope so the IP-native plugins run
    # even with no domain. Runs right after SCOPE, before port discovery needs the IPs.
    PipelineStage.IP_SCOPE_SEED: {PipelineStage.SCOPE},
    PipelineStage.WHOIS_DNS_INTEL: {PipelineStage.SCOPE},
    PipelineStage.SUBDOMAIN_ENUM: {PipelineStage.SCOPE},
    PipelineStage.DNS_RESOLUTION: {PipelineStage.SUBDOMAIN_ENUM},
    PipelineStage.IP_ENRICHMENT: {PipelineStage.DNS_RESOLUTION},
    # Cloud-storage discovery seeds candidate bucket names from the target apex and the
    # enumerated subdomains, so it depends only on SUBDOMAIN_ENUM and runs in parallel
    # with DNS resolution / live-host detection.
    PipelineStage.CLOUD_DISCOVERY: {PipelineStage.SUBDOMAIN_ENUM},
    # Reverse-DNS + CDN/origin classification needs the ASN/cloud enrichment done first, so
    # it can read each IP's provider/is_cdn/asn_org — hence a stage after IP_ENRICHMENT.
    PipelineStage.CLOUD_IP_ENRICHMENT: {PipelineStage.IP_ENRICHMENT},
    PipelineStage.LIVE_HOST_DETECTION: {PipelineStage.DNS_RESOLUTION},
    PipelineStage.PORT_DISCOVERY: {PipelineStage.DNS_RESOLUTION, PipelineStage.IP_SCOPE_SEED},
    PipelineStage.SERVICE_DETECTION: {
        PipelineStage.PORT_DISCOVERY,
        PipelineStage.LIVE_HOST_DETECTION,
    },
    PipelineStage.WAF_DETECTION: {PipelineStage.LIVE_HOST_DETECTION},
    PipelineStage.CMS_DETECTION: {PipelineStage.LIVE_HOST_DETECTION},
    # Sensitive-file / git / backup / env exposure probing needs live hosts to hit.
    PipelineStage.EXPOSURE_DISCOVERY: {PipelineStage.LIVE_HOST_DETECTION},
    PipelineStage.TECHNOLOGY_DETECTION: {PipelineStage.LIVE_HOST_DETECTION},
    PipelineStage.URL_COLLECTION: {PipelineStage.LIVE_HOST_DETECTION},
    # Recursive crawler: seeds from live hosts + collected URLs, follows in-scope links/
    # imports/specs, and feeds newly-discovered URLs back into the inventory. Runs after both
    # so it has a full seed set; URL probing then also probes what it discovered.
    PipelineStage.RECURSIVE_DISCOVERY: {
        PipelineStage.URL_COLLECTION,
        PipelineStage.LIVE_HOST_DETECTION,
    },
    # URL probing depends on collected + crawled URLs, so it runs after recursive discovery
    # (which itself runs concurrently with directory/JS discovery off URL_COLLECTION).
    PipelineStage.URL_PROBE: {
        PipelineStage.URL_COLLECTION,
        PipelineStage.RECURSIVE_DISCOVERY,
    },
    PipelineStage.DIRECTORY_DISCOVERY: {PipelineStage.URL_COLLECTION},
    # Adaptive/recursive directory discovery expands the directories feroxbuster/URL
    # collection actually found (never a blind walk) and probes framework-specific paths, so
    # it needs the directory results plus the detected stack (tech + CMS).
    PipelineStage.ADAPTIVE_DIRECTORY_DISCOVERY: {
        PipelineStage.DIRECTORY_DISCOVERY,
        PipelineStage.TECHNOLOGY_DETECTION,
        PipelineStage.CMS_DETECTION,
    },
    PipelineStage.JAVASCRIPT_DISCOVERY: {PipelineStage.URL_COLLECTION},
    # Secret scanning reads the collected JS URLs (and live-host response headers), so it
    # only needs URL_COLLECTION; it runs in parallel with the other URL-keyed stages.
    PipelineStage.SECRET_SCANNING: {PipelineStage.URL_COLLECTION},
    PipelineStage.URL_CLASSIFICATION: {PipelineStage.URL_COLLECTION},
    PipelineStage.SCREENSHOT_CAPTURE: {PipelineStage.LIVE_HOST_DETECTION},
    # OCR runs on the captured screenshots, so it waits for the capture stage.
    PipelineStage.SCREENSHOT_OCR: {PipelineStage.SCREENSHOT_CAPTURE},
    # Employee/OSINT collection fetches live-host pages, so it needs live hosts.
    PipelineStage.OSINT_COLLECTION: {PipelineStage.LIVE_HOST_DETECTION},
    PipelineStage.REPORT_GENERATION: {
        PipelineStage.WHOIS_DNS_INTEL,
        PipelineStage.IP_ENRICHMENT,
        PipelineStage.CLOUD_DISCOVERY,
        PipelineStage.CLOUD_IP_ENRICHMENT,
        PipelineStage.SERVICE_DETECTION,
        PipelineStage.WAF_DETECTION,
        PipelineStage.CMS_DETECTION,
        PipelineStage.EXPOSURE_DISCOVERY,
        PipelineStage.TECHNOLOGY_DETECTION,
        PipelineStage.URL_PROBE,
        PipelineStage.DIRECTORY_DISCOVERY,
        PipelineStage.ADAPTIVE_DIRECTORY_DISCOVERY,
        PipelineStage.JAVASCRIPT_DISCOVERY,
        PipelineStage.SECRET_SCANNING,
        PipelineStage.URL_CLASSIFICATION,
        PipelineStage.SCREENSHOT_CAPTURE,
        PipelineStage.SCREENSHOT_OCR,
        PipelineStage.OSINT_COLLECTION,
    },
}


def validate_dag() -> None:
    """Raise if STAGE_DEPENDENCIES has a cycle or references an unknown stage."""
    known = set(STAGE_DEPENDENCIES)
    resolved: set[PipelineStage] = set()
    remaining = dict(STAGE_DEPENDENCIES)
    while remaining:
        ready = [s for s, deps in remaining.items() if deps <= resolved]
        if not ready:
            raise ValueError(f"cycle detected among unresolved stages: {sorted(remaining)}")
        for stage in ready:
            if not remaining[stage] <= known:
                raise ValueError(f"stage {stage} depends on an unknown stage")
            resolved.add(stage)
            del remaining[stage]
