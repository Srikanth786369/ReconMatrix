"""Layered configuration: packaged defaults -> optional ``~/.reconmatrix/config.toml`` ->
environment variables (``RECONMATRIX_*``) -> explicit init kwargs (CLI flags).

The framework must work with zero configuration and zero API keys — every field below
has a usable default, and ``ExternalAPIKeys`` fields are all optional; an absent key
simply means that optional provider is skipped (see infrastructure/external_apis).
"""

from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel, Field
from pydantic_settings import (
    BaseSettings,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
    TomlConfigSettingsSource,
)

from reconmatrix.application.services.system_resources import resolve_concurrency
from reconmatrix.core.enums import ScanMode
from reconmatrix.infrastructure.config.modes import ModeProfile, profile_for

_PACKAGED_DEFAULTS_TOML = Path(__file__).parent / "defaults.toml"
_USER_CONFIG_TOML = Path.home() / ".reconmatrix" / "config.toml"


class ConcurrencyConfig(BaseModel):
    # 0 = auto-detect from CPU/RAM (see application.services.system_resources); any positive
    # value is honoured as-is. Default 10 preserves the framework's historical behaviour.
    max_concurrent_processes: int = 10
    max_ram_mb: int = 2048  # working-set ceiling; enforced as a concurrency cap
    feroxbuster_concurrency: int = 2
    katana_concurrency: int = 3
    # Overall wall-clock budget (seconds, NORMAL mode; scaled by the mode's timeout
    # multiplier) for per-host fan-out plugins (feroxbuster, nmap, gowitness). No new host
    # starts once it is spent; skipped hosts are recorded on the plugin run. 0 = unlimited.
    fanout_budget_seconds: int = 900


class UrlProbeConfig(BaseModel):
    """Active URL-probe (httpx over collected URLs) tuning."""

    max_urls: int = 5000  # cap probed URLs so a huge archive haul stays within budget
    favicon: bool = True  # request /favicon.ico and hash it (extra request per host)
    hash_body: bool = True  # sha256 the response body (content hash / change tracking)


class CMSConfig(BaseModel):
    """CMS detection tuning. ``wpscan_enum`` gates the opt-in WordPress enumeration
    (REST/XML-RPC/theme/plugins/version) — fingerprinting is always on, deep enumeration
    is off by default and never runs vuln scans/brute force/exploits."""

    max_hosts: int = 40
    wpscan_enum: bool = False


class FeroxbusterConfig(BaseModel):
    """Directory brute-force tuning. Defaults reproduce the historical behaviour;
    ``auto_tune`` (adaptive rate limiting + automatic thread reduction on 429/errors) is
    the one new default-on knob, since polite backoff is almost always wanted."""

    threads: int = 20
    max_hosts: int = 25
    wordlist: str | None = None  # absolute path override; None uses the bundled wordlist
    auto_tune: bool = True  # feroxbuster --auto-tune: back off on excessive errors/429s
    rate_limit: int | None = None  # optional requests/second cap (None = unlimited)


class CloudConfig(BaseModel):
    """Cloud storage bucket discovery tuning. Recon-only: buckets are probed with a single
    unauthenticated GET to infer existence + read/list exposure; never written to."""

    enabled: bool = True
    max_candidates: int = 60  # cap permuted candidate names so a scan stays bounded
    providers: list[str] = Field(default_factory=lambda: ["aws", "gcp", "azure", "digitalocean"])
    spaces_regions: list[str] = Field(default_factory=lambda: ["nyc3", "ams3"])
    # Per-probe ceiling (seconds): bounds a single GET *including DNS resolution*, which the
    # socket timeout alone does not cover, so one blackholed hostname can't hold a slot.
    probe_timeout_seconds: float = 6.0
    # Overall wall-clock deadline (seconds, NORMAL mode; scaled by the mode timeout
    # multiplier). No new probe starts once it is spent; results so far are kept and the run
    # records how many candidates were not probed. 0 = unlimited.
    deadline_seconds: int = 150
    max_concurrent_probes: int = 16


class OsintConfig(BaseModel):
    """Employee/OSINT collection. Fetches a few public pages per live host (home/contact/
    about/team + security.txt/humans.txt) and extracts published contact info."""

    enabled: bool = True
    max_hosts: int = 10


class ExposureConfig(BaseModel):
    """Sensitive-file / git / backup / env exposure probing. Read-only GETs of curated
    high-value paths on each live host; every hit is content-validated before it's
    reported, to avoid single-page-app catch-all false positives."""

    enabled: bool = True
    max_hosts: int = 15  # cap hosts probed so a large scope stays bounded


class AdaptiveDirectoryConfig(BaseModel):
    """Adaptive/recursive directory discovery. Expands directories that actually resolved
    (never a blind brute force) and probes framework-specific paths. Each host is calibrated
    with a soft-404 baseline so single-page-app catch-all 200s don't false-positive."""

    enabled: bool = True
    max_hosts: int = 15  # cap hosts probed so a large scope stays bounded
    max_probes: int = 800  # hard ceiling on total requests across all hosts
    recursion_depth: int = 2  # how many levels deep to expand resolved directories


class SecretsConfig(BaseModel):
    """Secret-scanning tuning. Reads JS bodies (bounded) + live-host response headers and
    matches a credential ruleset; masks every value and never validates it against the
    provider (recon lead only)."""

    enabled: bool = True
    max_js_files: int = 80  # cap JS bodies fetched for scanning
    scan_headers: bool = True  # also scan live-host response headers (no extra fetch)


class ScopeConfig(BaseModel):
    """Scope handling for explicitly-authorized IP/CIDR ranges."""

    # Hard cap on how many addresses an authorized CIDR is expanded into as seed IPs for the
    # IP-native plugins (naabu/nmap). A range with more hosts than this is passed to naabu as
    # the CIDR itself (naabu scans it natively) and not pre-expanded, so a /8 never becomes
    # millions of IP rows. A bare /32 or /128 is always seeded.
    max_ip_expansion: int = 1024


class AsnExpandConfig(BaseModel):
    """ASN/CIDR expansion — opt-in, scope-aware discovery of neighbouring IPs.

    Doubly gated: must be ``enabled`` at the settings layer AND ``allow_asn_expansion``
    at the per-scan Scope layer. A shared-hosting / CDN ASN (Cloudflare, AWS, etc.) is
    additionally filtered by name to prevent an unrelated tenant from pulling thousands
    of extra IPs into scope. Nothing here weakens the regular scope matcher.
    """

    enabled: bool = False  # off by default; set True + scope.allow_asn_expansion=True to activate
    # Hard cap on IPs added from ASN expansion per scan (not per-ASN). Protects against a
    # misdetected organisation owning a very large prefix.
    max_ips: int = 1024
    # An ASN is expanded only when at least this many of its IPs were already discovered
    # in-scope — a weak but useful signal that the ASN is "ours" rather than a shared
    # host like a CDN. 3 keeps small genuinely-owned ASNs in play while rejecting one-off
    # fronted CDN endpoints.
    min_in_scope_ips: int = 3
    # Light port sweep performed against the newly discovered IPs. Used by the companion
    # cidr-sweep plugin; unused when running naabu with its own full sweep.
    sweep_top_ports: int = 100


class CrawlConfig(BaseModel):
    """Recursive asset-discovery (the in-process crawler) budgets. All bounded so the
    crawler terminates predictably; every limit is scaled for FAST/DEEP by the mode profile
    where noted in the plugin."""

    enabled: bool = True
    max_depth: int = 2  # link/import hops from a seed URL
    max_requests: int = 400  # total fetches (the request budget)
    max_response_bytes: int = 1_500_000  # per-response size cap
    max_hosts: int = 25  # distinct in-scope hosts to crawl
    concurrency: int = 6  # simultaneous fetches
    per_request_timeout: float = 8.0
    time_budget_seconds: int = 180  # overall wall-clock budget (0 = unlimited)
    fetch_specs: bool = True  # fetch + parse OpenAPI/Swagger/GraphQL references


class ExternalAPIKeys(BaseModel):
    """All optional. A missing key means that provider is silently skipped."""

    shodan_key: str | None = None
    censys_id: str | None = None
    censys_secret: str | None = None
    virustotal_key: str | None = None
    securitytrails_key: str | None = None
    netcraft_key: str | None = None
    dnsdumpster_key: str | None = None
    github_token: str | None = None


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="RECONMATRIX_",
        env_nested_delimiter="__",
        extra="ignore",
    )

    workspace_base_dir: Path = Path("./reconmatrix-output")
    scan_mode: ScanMode = ScanMode.NORMAL
    enable_historical_diff: bool = True  # scan-over-scan diff at report time (Scope Engine toggle)
    default_plugin_timeout_seconds: int = 120
    default_plugin_retries: int = 1
    concurrency: ConcurrencyConfig = Field(default_factory=ConcurrencyConfig)
    feroxbuster: FeroxbusterConfig = Field(default_factory=FeroxbusterConfig)
    url_probe: UrlProbeConfig = Field(default_factory=UrlProbeConfig)
    cms: CMSConfig = Field(default_factory=CMSConfig)
    cloud: CloudConfig = Field(default_factory=CloudConfig)
    exposure: ExposureConfig = Field(default_factory=ExposureConfig)
    adaptive_directories: AdaptiveDirectoryConfig = Field(
        default_factory=AdaptiveDirectoryConfig
    )
    osint: OsintConfig = Field(default_factory=OsintConfig)
    secrets: SecretsConfig = Field(default_factory=SecretsConfig)
    scope: ScopeConfig = Field(default_factory=ScopeConfig)
    crawl: CrawlConfig = Field(default_factory=CrawlConfig)
    asn_expand: AsnExpandConfig = Field(default_factory=AsnExpandConfig)
    api_keys: ExternalAPIKeys = Field(default_factory=ExternalAPIKeys)

    @property
    def resolved_concurrency(self) -> int:
        """Effective process concurrency: the configured value, or auto-detected from
        CPU/RAM when set to 0, capped by the ``max_ram_mb`` ceiling."""
        return resolve_concurrency(
            self.concurrency.max_concurrent_processes, self.concurrency.max_ram_mb
        )

    @property
    def fanout_budget_seconds(self) -> float:
        """Effective fan-out budget for this scan mode (0 = unlimited)."""
        base = self.concurrency.fanout_budget_seconds
        return base * self.mode_profile.timeout_multiplier if base > 0 else 0.0

    @property
    def mode_profile(self) -> ModeProfile:
        """Scan-wide tuning (timeout multiplier, concurrency ceiling) for the selected
        ``scan_mode``, resolved against the (auto-/RAM-capped) base concurrency."""
        return profile_for(self.scan_mode, self.resolved_concurrency)

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        # Earlier sources win. init (explicit kwargs, i.e. CLI flags) > env vars >
        # user config file > packaged defaults.
        sources: list[PydanticBaseSettingsSource] = [init_settings, env_settings, dotenv_settings]
        if _USER_CONFIG_TOML.exists():
            sources.append(TomlConfigSettingsSource(settings_cls, toml_file=_USER_CONFIG_TOML))
        sources.append(TomlConfigSettingsSource(settings_cls, toml_file=_PACKAGED_DEFAULTS_TOML))
        return tuple(sources)
