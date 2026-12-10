"""Wires up the default plugin registry. This is the one place new tool plugins get
registered — adding a plugin never requires touching the orchestrator.
"""

from __future__ import annotations

from reconmatrix.application.plugins.registry import PluginRegistry
from reconmatrix.plugins.cloud.buckets import CloudBucketDiscoveryPlugin
from reconmatrix.plugins.cloud.ip_assets import CloudIpAssetPlugin
from reconmatrix.plugins.cms.cms_detection import CMSDetectionPlugin
from reconmatrix.plugins.crawl.recursive_crawl import RecursiveCrawlPlugin
from reconmatrix.plugins.directories.adaptive import AdaptiveDirectoryDiscoveryPlugin
from reconmatrix.plugins.directories.feroxbuster import FeroxbusterPlugin
from reconmatrix.plugins.dns.dig import DigPlugin
from reconmatrix.plugins.dns.dnsx import DnsxPlugin
from reconmatrix.plugins.exposure.sensitive_files import SensitiveFileProbePlugin
from reconmatrix.plugins.http.httpx_probe import HttpxPlugin
from reconmatrix.plugins.http.httpx_url_probe import HttpxUrlProbePlugin
from reconmatrix.plugins.javascript.js_endpoints import JsEndpointsPlugin
from reconmatrix.plugins.javascript.sourcemaps import SourceMapIntelPlugin
from reconmatrix.plugins.osint.employee_osint import EmployeeOsintPlugin
from reconmatrix.plugins.ports.naabu import NaabuPlugin
from reconmatrix.plugins.robots.robots_sitemap import RobotsSitemapPlugin
from reconmatrix.plugins.scope.asn_expand import AsnExpandPlugin
from reconmatrix.plugins.scope.ip_seed import IpScopeSeedPlugin
from reconmatrix.plugins.screenshots.gowitness import GowitnessPlugin
from reconmatrix.plugins.screenshots.ocr import ScreenshotOcrPlugin
from reconmatrix.plugins.secrets.secret_scanner import SecretScannerPlugin
from reconmatrix.plugins.services.nmap import NmapPlugin
from reconmatrix.plugins.subdomain.amass import AmassPlugin
from reconmatrix.plugins.subdomain.assetfinder import AssetfinderPlugin
from reconmatrix.plugins.subdomain.crtsh import CrtShPlugin
from reconmatrix.plugins.subdomain.findomain import FindomainPlugin
from reconmatrix.plugins.subdomain.subfinder import SubfinderPlugin
from reconmatrix.plugins.tech.js_libraries import JsLibraryFingerprintPlugin
from reconmatrix.plugins.tech.webanalyze import WebAnalyzePlugin
from reconmatrix.plugins.tech.whatweb import WhatWebPlugin
from reconmatrix.plugins.urls.gau import GauPlugin
from reconmatrix.plugins.urls.interesting_finding_detector import (
    InterestingFindingDetectorPlugin,
)
from reconmatrix.plugins.urls.katana import KatanaPlugin
from reconmatrix.plugins.urls.url_classifier import UrlClassifierPlugin
from reconmatrix.plugins.urls.waybackurls import WaybackurlsPlugin
from reconmatrix.plugins.urls.waymore import WaymorePlugin
from reconmatrix.plugins.waf.wafw00f import Wafw00fPlugin
from reconmatrix.plugins.whois.ip_enrichment import IpEnrichmentPlugin
from reconmatrix.plugins.whois.whois_plugin import WhoisPlugin


def build_default_registry(disabled: set[str] | None = None) -> PluginRegistry:
    """Build the default plugin registry. ``disabled`` (from ``PluginState``) names
    plugins to skip registering — a disabled plugin never runs and never shows in the
    progress UI. ``None`` (the default) registers everything, preserving historical
    behaviour."""
    skip = disabled or set()
    registry = PluginRegistry()
    for plugin in (
        # Stage 0 — seed IP records from explicitly-authorized IP/CIDR scope (no-op without)
        IpScopeSeedPlugin(),
        # Stage 1 — passive subdomain enumeration
        SubfinderPlugin(),
        AssetfinderPlugin(),
        FindomainPlugin(),
        AmassPlugin(),
        CrtShPlugin(),
        # Stage 2 — WHOIS/DNS intelligence + ASN/cloud/CDN enrichment
        WhoisPlugin(),
        DigPlugin(),
        # DNS resolution
        DnsxPlugin(),
        # ASN/cloud/CDN enrichment — depends on resolved IPs, so it runs in its own
        # IP_ENRICHMENT stage (after DNS_RESOLUTION), not alongside whois/dig.
        IpEnrichmentPlugin(),
        # Cloud storage bucket discovery (S3/GCS/Azure Blob/DO Spaces) — seeds candidate
        # names from the target + enumerated subdomains, so it runs after SUBDOMAIN_ENUM.
        CloudBucketDiscoveryPlugin(),
        # Reverse-DNS + CDN/origin classification of the enriched IPs — runs after
        # IP_ENRICHMENT so it can read each IP's provider/is_cdn/asn_org.
        CloudIpAssetPlugin(),
        # Opt-in: expand neighbour IPs via the discovered ASNs' announced prefixes.
        # Skipped cleanly unless BOTH settings.asn_expand.enabled AND
        # scope.allow_asn_expansion are true, and shared-hosting / CDN ASNs are
        # deny-listed regardless.
        AsnExpandPlugin(),
        # Stage 3 — live host detection
        HttpxPlugin(),
        # Stage 4 — technology detection (multiple corroborating sources → merged with
        # confidence + "detected by" provenance in the report). WebAnalyze is skipped
        # cleanly when its binary is absent; js-libraries fingerprints from collected JS URLs.
        WhatWebPlugin(),
        WebAnalyzePlugin(),
        JsLibraryFingerprintPlugin(),
        # Stage 5 — WAF detection
        Wafw00fPlugin(),
        # CMS/framework fingerprinting (+ opt-in WordPress enumeration)
        CMSDetectionPlugin(),
        # Sensitive-file / git / backup / env exposure probing (curated high-value paths,
        # content-validated so SPA catch-alls don't false-positive).
        SensitiveFileProbePlugin(),
        # robots.txt / sitemap.xml parsing — hidden paths become findings, advertised URLs
        # become scoped, classified inventory entries.
        RobotsSitemapPlugin(),
        # Stage 6 — port discovery + service detection
        NaabuPlugin(),
        NmapPlugin(),
        # Stage 7 — URL collection + classification
        GauPlugin(),
        WaybackurlsPlugin(),
        WaymorePlugin(),
        KatanaPlugin(),
        # Recursive discovery — crawls in-scope links/imports/specs from the seed set.
        RecursiveCrawlPlugin(),
        # URL probing — actively probes every collected URL for status/title/tech/etc.
        HttpxUrlProbePlugin(),
        UrlClassifierPlugin(),
        InterestingFindingDetectorPlugin(),
        # Stage 8 — directory discovery
        FeroxbusterPlugin(),
        # Adaptive/recursive expansion of the directories that resolved + framework-specific
        # paths (context-aware, never a blind wordlist walk). Runs after directory + tech/CMS.
        AdaptiveDirectoryDiscoveryPlugin(),
        # Stage 9 — JavaScript discovery + endpoint extraction
        JsEndpointsPlugin(),
        # Source-map intelligence — recovers original sources from reachable *.map files and
        # re-scans them for secrets/endpoints (runs alongside js-endpoints).
        SourceMapIntelPlugin(),
        # Secret detection — scans JS bodies + response headers for credential-shaped
        # strings (masked, never validated). Runs off URL_COLLECTION like the JS stage.
        SecretScannerPlugin(),
        # Employee/organization OSINT — public contact info from live-host pages.
        EmployeeOsintPlugin(),
        # Stage 10 — screenshots
        GowitnessPlugin(),
        # OCR the captured screenshots (tesseract) — emails/versions/frameworks/login-admin
        # -error indicators become report intelligence + findings. Skipped if tesseract absent.
        ScreenshotOcrPlugin(),
    ):
        if plugin.name not in skip:
            registry.register(plugin)
    return registry
