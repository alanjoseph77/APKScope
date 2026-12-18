"""Pydantic models shared by the analysers, the API and the CLI."""

from __future__ import annotations

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, Field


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


# --- Scan ----------------------------------------------------------------------------


class ScanStatus(str, Enum):
    queued = "queued"
    analyzing = "analyzing"
    decompiling = "decompiling"
    done = "done"
    failed = "failed"


class ScanSummary(BaseModel):
    id: int
    filename: str
    sha256: str
    size: int
    status: ScanStatus
    package: str | None = None
    created_at: datetime
    finished_at: datetime | None = None
    error: str | None = None


class ScanDetail(ScanSummary):
    manifest: ManifestReport | None = None
    decompile: DecompileResult | None = None


DomainConfig.model_rebuild()
