"""Enumerations shared across the domain, application, and infrastructure layers."""

from __future__ import annotations

from enum import StrEnum


class ScanMode(StrEnum):
    """How aggressively a scan runs. ``NORMAL`` is the default and reproduces the
    framework's historical behavior exactly; ``FAST`` favours speed (shorter timeouts,
    more parallelism, and — as later modules wire it — passive sources and small
    wordlists); ``DEEP`` favours discovery (longer timeouts and, later, larger wordlists
    and maximum crawling). ``AGGRESSIVE`` layers onto ``DEEP`` with even longer timeouts,
    maximum wordlists / crawl depth, and widened concurrency — meant for authorised
    long-running engagements where discovery completeness beats wall-clock budget.
    Still recon-only: nothing about this mode weakens scope enforcement, retries past
    a WAF block, or evades rate-limit signals."""

    FAST = "fast"
    NORMAL = "normal"
    DEEP = "deep"
    AGGRESSIVE = "aggressive"


class PipelineStage(StrEnum):
    SCOPE = "scope"
    IP_SCOPE_SEED = "ip_scope_seed"
    WHOIS_DNS_INTEL = "whois_dns_intel"
    SUBDOMAIN_ENUM = "subdomain_enum"
    DNS_RESOLUTION = "dns_resolution"
    IP_ENRICHMENT = "ip_enrichment"
    CLOUD_DISCOVERY = "cloud_discovery"
    CLOUD_IP_ENRICHMENT = "cloud_ip_enrichment"
    LIVE_HOST_DETECTION = "live_host_detection"
    PORT_DISCOVERY = "port_discovery"
    SERVICE_DETECTION = "service_detection"
    URL_COLLECTION = "url_collection"
    RECURSIVE_DISCOVERY = "recursive_discovery"
    URL_PROBE = "url_probe"
    DIRECTORY_DISCOVERY = "directory_discovery"
    ADAPTIVE_DIRECTORY_DISCOVERY = "adaptive_directory_discovery"
    TECHNOLOGY_DETECTION = "technology_detection"
    JAVASCRIPT_DISCOVERY = "javascript_discovery"
    SECRET_SCANNING = "secret_scanning"
    WAF_DETECTION = "waf_detection"
    CMS_DETECTION = "cms_detection"
    EXPOSURE_DISCOVERY = "exposure_discovery"
    SCREENSHOT_CAPTURE = "screenshot_capture"
    SCREENSHOT_OCR = "screenshot_ocr"
    OSINT_COLLECTION = "osint_collection"
    URL_CLASSIFICATION = "url_classification"
    REPORT_GENERATION = "report_generation"


class PluginStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    SUCCESS = "success"
    FAILED = "failed"
    TIMED_OUT = "timed_out"
    SKIPPED = "skipped"
    CANCELLED = "cancelled"


class ScanStatus(StrEnum):
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class Protocol(StrEnum):
    TCP = "tcp"
    UDP = "udp"


class DNSRecordType(StrEnum):
    A = "A"
    AAAA = "AAAA"
    CNAME = "CNAME"
    MX = "MX"
    TXT = "TXT"
    NS = "NS"
    SOA = "SOA"
    PTR = "PTR"
    CAA = "CAA"
    SRV = "SRV"


class URLCategory(StrEnum):
    ADMIN = "admin"
    LOGIN = "login"
    LOGOUT = "logout"
    REGISTER = "register"
    FORGOT_PASSWORD = "forgot_password"
    AUTH = "auth"
    API = "api"
    REST = "rest"
    GRAPHQL = "graphql"
    SWAGGER = "swagger"
    UPLOAD = "upload"
    DOWNLOAD = "download"
    SEARCH = "search"
    PAYMENT = "payment"
    REDIRECT = "redirect"
    CALLBACK = "callback"
    WEBHOOK = "webhook"
    STATIC = "static"
    JAVASCRIPT = "javascript"
    IMAGE = "image"
    CSS = "css"
    MEDIA = "media"
    ROBOTS = "robots"
    SITEMAP = "sitemap"
    SECURITY_TXT = "security_txt"
    INTERESTING = "interesting"


class FindingType(StrEnum):
    GIT_EXPOSURE = "git_exposure"
    ENV_EXPOSURE = "env_exposure"
    BACKUP_FILE = "backup_file"
    CONFIG_EXPOSURE = "config_exposure"
    HIDDEN_FILE = "hidden_file"
    INTERESTING_EXTENSION = "interesting_extension"
    ADMIN_PANEL = "admin_panel"
    LOGIN_PAGE = "login_page"
    API_DOCS = "api_docs"
    CLOUD_STORAGE_BUCKET = "cloud_storage_bucket"
    DEVOPS_TOOL = "devops_tool"
    DATABASE_CONSOLE = "database_console"
    STATUS_PAGE = "status_page"
    PHPINFO_EXPOSURE = "phpinfo_exposure"
    DOCKER_KUBERNETES = "docker_kubernetes"
    OAUTH_SSO = "oauth_sso"
    WEBHOOK_ENDPOINT = "webhook_endpoint"
    SENSITIVE_FILE = "sensitive_file"


class Severity(StrEnum):
    """Triage severity for a recon exposure — an analyst-attention band ranking *potential
    impact if the exposure is real and reachable*, so the report can lead with what matters
    (risk-first) instead of raw data volume.

    This is never a confirmed vulnerability verdict: ReconMatrix is recon-only and never
    validates or exploits anything it surfaces. ``INFO`` items are context (entry points,
    inventory), not risk.
    """

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class CloudProvider(StrEnum):
    AWS = "aws"
    GCP = "gcp"
    AZURE = "azure"
    CLOUDFLARE = "cloudflare"
    AKAMAI = "akamai"
    FASTLY = "fastly"
    DIGITALOCEAN = "digitalocean"
    OVH = "ovh"
    ORACLE = "oracle"
    ALIBABA = "alibaba"
    HETZNER = "hetzner"
    LINODE = "linode"
    UNKNOWN = "unknown"
