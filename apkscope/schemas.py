"""Pydantic models shared by the analysers, the API and the CLI."""

from __future__ import annotations

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, Field, computed_field


class Severity(str, Enum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class StaticIssue(BaseModel):
    """A problem spotted from static data alone (manifest, network security config).

    The full findings model (OWASP API Top 10 mapping, evidence, fix advice) arrives with
    feature 5; these issues will be folded into it.
    """

    id: str = Field(description="Stable rule id, e.g. MANIFEST_DEBUGGABLE")
    severity: Severity
    title: str
    detail: str
    location: str | None = Field(default=None, description="Component name or config element")
    recommendation: str | None = None


# --- Network security config -------------------------------------------------------


class TrustAnchors(BaseModel):
    system: bool = False
    user: bool = False
    custom: list[str] = Field(default_factory=list, description="@raw/... certificate sources")


class Pin(BaseModel):
    digest: str
    value: str


class PinSet(BaseModel):
    expiration: str | None = None
    pins: list[Pin] = Field(default_factory=list)


class DomainConfig(BaseModel):
    domains: list[str] = Field(default_factory=list)
    include_subdomains: list[bool] = Field(default_factory=list)
    cleartext_permitted: bool | None = None
    trust_anchors: TrustAnchors | None = None
    pin_set: PinSet | None = None
    nested: list["DomainConfig"] = Field(default_factory=list)


class NetworkSecurityConfig(BaseModel):
    source: str | None = Field(default=None, description="Path inside the APK")
    base_cleartext_permitted: bool | None = None
    base_trust_anchors: TrustAnchors | None = None
    domain_configs: list[DomainConfig] = Field(default_factory=list)
    debug_overrides: TrustAnchors | None = None
    parse_error: str | None = None


# --- Manifest ------------------------------------------------------------------------


class IntentFilter(BaseModel):
    actions: list[str] = Field(default_factory=list)
    categories: list[str] = Field(default_factory=list)
    schemes: list[str] = Field(default_factory=list)
    hosts: list[str] = Field(default_factory=list)
    paths: list[str] = Field(default_factory=list)
    auto_verify: bool = False

    @property
    def is_launcher(self) -> bool:
        return (
            "android.intent.action.MAIN" in self.actions
            and "android.intent.category.LAUNCHER" in self.categories
        )

    @property
    def is_browsable(self) -> bool:
        return "android.intent.category.BROWSABLE" in self.categories


class Component(BaseModel):
    type: str = Field(description="activity | activity-alias | service | receiver | provider")
    name: str
    exported: bool
    exported_reason: str = Field(description="explicit | intent-filter | provider-default | default")
    permission: str | None = None
    read_permission: str | None = None
    write_permission: str | None = None
    authorities: list[str] = Field(default_factory=list)
    grant_uri_permissions: bool = False
    target_activity: str | None = None
    intent_filters: list[IntentFilter] = Field(default_factory=list)

    @property
    def is_launcher(self) -> bool:
        return any(f.is_launcher for f in self.intent_filters)


class Permission(BaseModel):
    name: str
    protection_level: str | None = Field(
        default=None, description="normal | dangerous | signature | ... (from androguard's data)"
    )
    label: str | None = None


class DeclaredPermission(BaseModel):
    name: str
    protection_level: str | None = None


class DeepLink(BaseModel):
    component: str
    url: str
    auto_verify: bool


class ManifestReport(BaseModel):
    package: str
    version_name: str | None = None
    version_code: str | None = None
    min_sdk: int | None = None
    target_sdk: int | None = None
    app_label: str | None = None
    debuggable: bool = False
    allow_backup: bool = True
    uses_cleartext_traffic: bool | None = Field(
        default=None, description="Explicit android:usesCleartextTraffic value, if set"
    )
    cleartext_traffic_effective: bool = Field(
        description="What the platform actually allows for the default domain, after the "
        "network security config and the target SDK default are applied"
    )
    cleartext_reason: str
    network_security_config_ref: str | None = None
    network_security_config: NetworkSecurityConfig | None = None
    permissions: list[Permission] = Field(default_factory=list)
    declared_permissions: list[DeclaredPermission] = Field(default_factory=list)
    components: list[Component] = Field(default_factory=list)
    deep_links: list[DeepLink] = Field(default_factory=list)
    issues: list[StaticIssue] = Field(default_factory=list)

    @property
    def exported_components(self) -> list[Component]:
        return [c for c in self.components if c.exported]


# --- Decompilation -------------------------------------------------------------------


class JsBundle(BaseModel):
    path: str
    size: int
    hermes: bool = Field(description="True if the bundle is Hermes bytecode, not plain JS")


class DecompileResult(BaseModel):
    ok: bool
    output_dir: str | None = None
    sources_dir: str | None = None
    resources_dir: str | None = None
    java_files: int = 0
    kotlin_metadata_files: int = 0
    jadx_errors: int = 0
    duration_seconds: float = 0.0
    jadx_version: str | None = None
    js_bundles: list[JsBundle] = Field(default_factory=list)
    message: str | None = None
    log_tail: str | None = None


# --- API extraction (feature 2) ------------------------------------------------------


class SourceLocation(BaseModel):
    file: str = Field(description="Path relative to the decompiled output or the APK")
    line: int
    snippet: str | None = None


class ApiCall(BaseModel):
    """One HTTP call site found in code: a Retrofit method, an OkHttp request, etc."""

    kind: str = Field(description="retrofit | okhttp | volley | js-fetch | js-axios | url-literal")
    method: str | None = Field(default=None, description="HTTP method, or None if unknown")
    target: str = Field(description="Absolute URL or a path relative to a base URL")
    location: SourceLocation
    query_params: list[str] = Field(default_factory=list)
    auth_hints: list[str] = Field(
        default_factory=list,
        description="Evidence of auth at the call site, e.g. 'header:Authorization', 'query:api_key'",
    )


class BaseUrl(BaseModel):
    url: str
    kind: str = Field(description="retrofit-baseurl | js-baseurl | constant")
    location: SourceLocation


class SecretFinding(BaseModel):
    rule: str
    title: str
    severity: Severity
    redacted: str = Field(description="The value with its middle masked")
    fingerprint: str = Field(description="sha256 of the value, to match it across scans")
    entropy: float
    location: SourceLocation

    @computed_field(description="high for a provider-specific key format, medium or low for a generic key = value match by randomness")  # type: ignore[prop-decorator]
    @property
    def confidence(self) -> str:
        if self.rule != "generic_secret":
            return "high"
        return "medium" if self.entropy >= 4.0 else "low"


class ExtractionResult(BaseModel):
    files_scanned: int = 0
    skipped_large: list[str] = Field(default_factory=list, description="Files over the size limit, not scanned")
    truncated: bool = Field(False, description="The time limit ran out; results are partial")
    java_files_total: int = 0
    java_files_library: dict[str, int] = Field(
        default_factory=dict, description="Java files skipped as known library code (androidx, kotlin, ...), by package"
    )
    base_urls: list[BaseUrl] = Field(default_factory=list)
    calls: list[ApiCall] = Field(default_factory=list)
    secrets: list[SecretFinding] = Field(default_factory=list)
    global_auth_hints: list[str] = Field(
        default_factory=list,
        description="Auth added for every request, e.g. by an OkHttp interceptor",
    )


# --- Endpoint inventory (feature 3) ----------------------------------------------------


class AuthStyle(str, Enum):
    bearer = "bearer"
    api_key = "api_key"
    basic = "basic"
    none = "none"


class EndpointOut(BaseModel):
    id: int | None = None
    scheme: str
    host: str
    path: str
    method: str = Field(description="GET, POST, ... or UNKNOWN for bare URL literals")
    query_params: list[str] = Field(default_factory=list)
    auth_style: AuthStyle
    auth_evidence: str | None = None
    sources: list[str] = Field(default_factory=list, description="Extractor kinds that found it")
    likely_api: bool = True
    base_url_inferred: bool = False
    base_url_candidates: list[str] = Field(
        default_factory=list, description="Other base URLs that could apply when the base was a guess"
    )
    app_route: bool = Field(False, description="Looks like an app screen route (deep link), not an API call")
    app_owned: bool = Field(False, description="On code hosting, in a repository named like the app itself")
    occurrences: list[SourceLocation] = Field(default_factory=list)

    @property
    def url(self) -> str:
        return f"{self.scheme}://{self.host}{self.path}"

    @computed_field(description="api, asset, route, own_repo, docs or other")  # type: ignore[prop-decorator]
    @property
    def category(self) -> str:
        from apkscope.inventory import endpoint_category

        return endpoint_category(self)

    @computed_field(description="high, medium or low: how sure APKScope is about the full URL and method")  # type: ignore[prop-decorator]
    @property
    def confidence(self) -> str:
        from apkscope.inventory import endpoint_confidence

        return endpoint_confidence(self)


class HostOut(BaseModel):
    id: int | None = None
    host: str
    schemes: list[str]
    endpoint_count: int
    non_production: bool = Field(description="Looks like dev/staging/test infrastructure")
    third_party: bool = Field(False, description="Docs, source hosting or SDK host; not the app's backend")
    app_owned: bool = Field(False, description="Code-hosting host with URLs in the app developer's own repository")
    verification: str | None = Field(None, description="How ownership was proven: dns, http or private-network")
    confirmed: bool = False
    confirmed_at: datetime | None = None


# --- Findings and active checks (features 4 and 5) -------------------------------------


class FindingSource(str, Enum):
    static = "static"
    active = "active"


class FindingOut(BaseModel):
    id: int | None = None
    source: FindingSource
    rule_id: str
    severity: Severity
    title: str
    description: str
    owasp: str | None = Field(default=None, description="OWASP API Top 10 (2023) code, e.g. API8:2023")
    owasp_name: str | None = None
    location: str | None = Field(default=None, description="file:line, component, or URL")
    endpoint: str | None = None
    evidence: dict = Field(default_factory=dict)
    recommendation: str | None = None
    check_run_id: int | None = None
    triage: str = Field("open", description="open, confirmed, accepted (risk accepted), false_positive or fixed")
    triage_note: str | None = None

    @computed_field(description="Stable id for this finding across re-runs and app versions")  # type: ignore[prop-decorator]
    @property
    def key(self) -> str:
        import hashlib

        raw = "|".join([self.rule_id, self.title, self.location or "", self.endpoint or ""])
        return hashlib.sha1(raw.encode()).hexdigest()[:16]


TRIAGE_STATES = ("open", "confirmed", "accepted", "false_positive", "fixed")


class TriageRequest(BaseModel):
    status: str = Field(description="open, confirmed, accepted, false_positive or fixed")
    note: str | None = Field(None, max_length=2000)


class ScanComparison(BaseModel):
    """What changed between two scans (usually two versions of the same app)."""

    base_id: int
    head_id: int
    base_version: str | None = None
    head_version: str | None = None
    endpoints_added: list[str] = Field(default_factory=list)
    endpoints_removed: list[str] = Field(default_factory=list)
    hosts_added: list[str] = Field(default_factory=list)
    hosts_removed: list[str] = Field(default_factory=list)
    findings_new: list[FindingOut] = Field(default_factory=list)
    findings_resolved: list[FindingOut] = Field(default_factory=list)
    secrets_added: list[SecretFinding] = Field(default_factory=list)
    secrets_removed: list[SecretFinding] = Field(default_factory=list)
    permissions_added: list[str] = Field(default_factory=list)
    permissions_removed: list[str] = Field(default_factory=list)


CHECK_IDS = ("missing_auth", "bola", "rate_limit", "verbose_errors", "cors", "transport")


class CheckRunRequest(BaseModel):
    host_ids: list[int] = Field(min_length=1, description="Hosts to test; each must be confirmed first")
    checks: list[str] = Field(default_factory=lambda: list(CHECK_IDS))
    auth_header: str | None = Field(
        default=None,
        description="Optional 'Name: value' sent with authenticated requests (e.g. "
        "'Authorization: Bearer <token>' for a test account). Never stored.",
    )
    max_requests: int = Field(default=300, ge=1, le=5000, description="Hard cap for the whole run")
    burst_size: int = Field(default=30, ge=5, le=500, description="Requests sent for the rate-limit check")
    delay_ms: int = Field(default=100, ge=0, le=10000, description="Pause between requests (except the burst)")
    timeout_seconds: float = Field(default=10, gt=0, le=120)
    max_endpoints_per_host: int = Field(default=25, ge=1, le=500)
    verify_tls: bool = True


class CheckRunStatus(str, Enum):
    queued = "queued"
    running = "running"
    done = "done"
    failed = "failed"


class CheckRunOut(BaseModel):
    id: int
    scan_id: int
    status: CheckRunStatus
    hosts: list[str]
    checks: list[str]
    requests_sent: int = 0
    findings: int = 0
    log: list[str] = Field(default_factory=list)
    error: str | None = None
    created_at: datetime
    finished_at: datetime | None = None


# --- Scan ----------------------------------------------------------------------------


class ScanStatus(str, Enum):
    queued = "queued"
    analyzing = "analyzing"
    decompiling = "decompiling"
    extracting = "extracting"
    done = "done"
    failed = "failed"


class ScanSummary(BaseModel):
    id: int
    filename: str
    sha256: str
    size: int
    format: str = Field(default="apk", description="apk or aab (Android App Bundle)")
    status: ScanStatus
    package: str | None = None
    created_at: datetime
    finished_at: datetime | None = None
    error: str | None = None
    version_name: str | None = None
    app_label: str | None = None
    severity_counts: dict[str, int] = Field(
        default_factory=dict, description="Findings by severity, leaving out ones marked false positive or fixed"
    )
    risk_score: int | None = Field(None, description="0 (nothing found) to 100, from the open findings")
    endpoint_count: int = Field(0, description="Likely API endpoints")


class ScanProgress(BaseModel):
    """Where a running scan is. Written at most about once a second."""

    stage: str
    done: int = 0
    total: int = 0
    current: str | None = None
    updated_at: datetime | None = None


class ScanDetail(ScanSummary):
    progress: ScanProgress | None = None
    manifest: ManifestReport | None = None
    decompile: DecompileResult | None = None
    extraction_stats: dict | None = None


DomainConfig.model_rebuild()
