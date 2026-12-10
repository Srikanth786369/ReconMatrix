"""Interesting-asset detection rules (application/services/interesting.py)."""

from __future__ import annotations

from reconmatrix.application.services.interesting import detect_url_findings
from reconmatrix.core.domain.url import URL
from reconmatrix.core.enums import FindingType


def _url(raw: str) -> URL:
    return URL.from_raw(raw, raw, "gau")


def _finding_types(raw: str) -> set[FindingType]:
    return {f.finding_type for f in detect_url_findings(_url(raw))}


def test_detects_git_exposure() -> None:
    assert FindingType.GIT_EXPOSURE in _finding_types("https://example.com/.git/HEAD")


def test_detects_env_exposure() -> None:
    assert FindingType.ENV_EXPOSURE in _finding_types("https://example.com/.env")


def test_detects_backup_file_over_config() -> None:
    # A backup of a config file should be tagged BACKUP_FILE, not double-tagged as
    # CONFIG_EXPOSURE too (the two rules are mutually exclusive by design).
    types = _finding_types("https://example.com/config.yml.bak")
    assert FindingType.BACKUP_FILE in types
    assert FindingType.CONFIG_EXPOSURE not in types


def test_detects_config_exposure() -> None:
    assert FindingType.CONFIG_EXPOSURE in _finding_types("https://example.com/app.yaml")


def test_detects_devops_tools() -> None:
    assert FindingType.DEVOPS_TOOL in _finding_types("https://jenkins.example.com/")
    assert FindingType.DEVOPS_TOOL in _finding_types("https://example.com/grafana/login")


def test_detects_database_console() -> None:
    assert FindingType.DATABASE_CONSOLE in _finding_types("https://example.com/phpmyadmin/")


# --- false-positive suppression: keyword-in-content-path is a topic, not an instance ----

def test_devops_keyword_on_content_page_is_not_a_finding() -> None:
    # hunter.io/technologies/<tool> are marketing pages *about* a tool, not exposed tools.
    for raw in (
        "https://hunter.io/technologies/grafana",
        "https://hunter.io/fr/technologies/jenkins",
        "https://hunter.io/technologies/gitlab",
        "https://hunter.io/try/search/prometheus.io",
    ):
        assert FindingType.DEVOPS_TOOL not in _finding_types(raw), raw


def test_database_keyword_on_content_page_is_not_a_finding() -> None:
    for raw in (
        "https://hunter.io/technologies/phpmyadmin",
        "https://hunter.io/fr/technologies/adminer",
    ):
        assert FindingType.DATABASE_CONSOLE not in _finding_types(raw), raw


def test_devops_keyword_in_search_result_slug_is_not_a_finding() -> None:
    # The keyword here is a person's surname in an email-finder result.
    assert FindingType.DEVOPS_TOOL not in _finding_types(
        "https://hunter.io/email-finder/adobe.com/april+jenkins"
    )


def test_admin_keyword_in_source_file_is_not_a_finding() -> None:
    # Component source paths harvested from bundles/sourcemaps are not served admin panels.
    for raw in (
        "https://hunter.io/pages/Dashboard/Index.tsx",
        "https://hunter.io/pages/Dashboard/DataPlan.tsx",
    ):
        assert FindingType.ADMIN_PANEL not in _finding_types(raw), raw


def test_api_docs_keyword_on_content_page_is_not_a_finding() -> None:
    for raw in (
        "https://hunter.io/technologies/graphql",
        "https://hunter.io/technologies/redoc",
        "https://hunter.io/try/search/swagger.io",
    ):
        assert FindingType.API_DOCS not in _finding_types(raw), raw


def test_tool_keyword_on_asset_host_is_not_a_finding() -> None:
    # logos.hunter.io/gitlab.com serves gitlab.com's logo; the keyword is an asset name.
    assert FindingType.DEVOPS_TOOL not in _finding_types("https://logos.hunter.io/gitlab.com")


def test_real_devops_tool_still_detected_despite_suppression() -> None:
    # The suppression must not weaken genuine detections: a tool on its own subdomain or at
    # a root path still fires.
    assert FindingType.DEVOPS_TOOL in _finding_types("https://grafana.hunter.io/login")
    assert FindingType.DEVOPS_TOOL in _finding_types("https://hunter.io/jenkins/")
    assert FindingType.DATABASE_CONSOLE in _finding_types("https://hunter.io/phpmyadmin/")


def test_detects_cloud_storage_bucket() -> None:
    assert FindingType.CLOUD_STORAGE_BUCKET in _finding_types(
        "https://my-bucket.s3.amazonaws.com/file.txt"
    )
    assert FindingType.CLOUD_STORAGE_BUCKET in _finding_types(
        "https://storage.googleapis.com/my-bucket/file.txt"
    )


def test_detects_docker_kubernetes_exposure() -> None:
    assert FindingType.DOCKER_KUBERNETES in _finding_types("https://example.com/docker-compose.yml")


def test_detects_phpinfo_exposure() -> None:
    assert FindingType.PHPINFO_EXPOSURE in _finding_types("https://example.com/phpinfo.php")


def test_detects_status_page() -> None:
    assert FindingType.STATUS_PAGE in _finding_types("https://example.com/actuator/health")


def test_detects_admin_panel_and_login_page() -> None:
    types = _finding_types("https://example.com/admin/login")
    assert FindingType.ADMIN_PANEL in types
    assert FindingType.LOGIN_PAGE in types


def test_detects_api_docs() -> None:
    assert FindingType.API_DOCS in _finding_types("https://example.com/swagger-ui/")
    assert FindingType.API_DOCS in _finding_types("https://example.com/graphql")


def test_detects_oauth_sso() -> None:
    assert FindingType.OAUTH_SSO in _finding_types("https://example.com/auth/sso/callback")


def test_clean_url_yields_no_findings() -> None:
    assert _finding_types("https://example.com/about-us") == set()


# --- False-positive suppression learned from real scan data (t-mobile/telekom) ---


def test_download_archives_are_not_backup_files() -> None:
    # Press kits, drivers and other distributables are legitimate downloads, not backups.
    for raw in (
        "https://example.com/blob/187494/abc/dl-press-image-ceo.zip",
        "https://example.com/action/ts-en/581514/user.zip",
        "https://example.com/driver/otccce_linux_amd64.tar.gz",
        "https://example.com/dl-waller-pressebild-zip-data.zip",
    ):
        assert FindingType.BACKUP_FILE not in _finding_types(raw), raw


def test_real_backups_and_dumps_are_still_flagged() -> None:
    for raw in (
        "https://example.com/backup.zip",
        "https://example.com/db-backup.tar.gz",
        "https://example.com/dump.sql",
        "https://example.com/site.sql.gz",
        "https://example.com/www.bak",
    ):
        assert FindingType.BACKUP_FILE in _finding_types(raw), raw


def test_object_storage_static_files_are_not_admin_panels() -> None:
    # Django-admin JS shipped to an OBS/S3 bucket under /admin/js/ is a stored asset, even
    # when the module path has no .js extension (crawled core-js module names).
    bucket = "vil-vcs-production-public.obs.eu-de.otc.t-systems.com"
    assert FindingType.ADMIN_PANEL not in _finding_types(f"https://{bucket}/admin/js/vendor/select2/core")
    assert FindingType.ADMIN_PANEL not in _finding_types("https://x.s3.eu-west-1.amazonaws.com/admin/login")


def test_oauth_authorize_endpoint_is_not_an_admin_panel() -> None:
    # A Keycloak realm named "admin" in an OIDC authorization URL is a login redirect.
    raw = "https://auth.example.com/realms/admin/protocol/openid-connect/auth?client_id=x&response_type=code"
    assert FindingType.ADMIN_PANEL not in _finding_types(raw)


def test_admin_js_asset_is_not_an_admin_panel() -> None:
    assert FindingType.ADMIN_PANEL not in _finding_types("https://example.com/admin/js/actions.js")


def test_auth_keyword_on_documentation_host_is_not_a_finding() -> None:
    # docs.target.com/.../sso/sso-ad.html is a manual about SSO, not a live SSO endpoint.
    for raw in (
        "https://docs.example.com/nac/5.0/en/authentication/sso/sso-ad.html",
        "https://help.example.com/articles/jira-integration",
        "https://support.example.com/kb/grafana-setup",
    ):
        types = _finding_types(raw)
        assert FindingType.OAUTH_SSO not in types, raw
        assert FindingType.DEVOPS_TOOL not in types, raw


def test_tool_keyword_in_image_filename_is_not_a_finding() -> None:
    # A marketing image named after a tool (a HubSpot "Jira_feature.png", a screenshot
    # "grafana-dashboard.png") is not a live instance — a keyword in a static-asset filename
    # must not raise a devops-tool finding. This was the single largest false positive.
    for raw in (
        "https://www.example.com/hubfs/Jira_feature.png",
        "https://example.com/files/jira-banner.jpg",
        "https://example.com/media/grafana-dashboard.webp",
        "https://example.com/downloads/confluence-guide.pdf",
    ):
        assert FindingType.DEVOPS_TOOL not in _finding_types(raw), raw


def test_genuine_admin_console_is_still_flagged() -> None:
    # The real survivors must be preserved.
    assert FindingType.ADMIN_PANEL in _finding_types("https://auth.example.com/admin/master/console")
    assert FindingType.ADMIN_PANEL in _finding_types("https://example.com/management/admin/index.jsp")
