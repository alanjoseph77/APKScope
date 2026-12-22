"""ORM tables."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from apkscope.db import Base
from apkscope.schemas import (
    AuthStyle,
    CheckRunOut,
    CheckRunStatus,
    DecompileResult,
    FindingOut,
    FindingSource,
    EndpointOut,
    HostOut,
    SecretFinding,
    Severity,
    SourceLocation,
    ManifestReport,
    ScanDetail,
    ScanProgress,
    ScanStatus,
    ScanSummary,
)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    filename: Mapped[str] = mapped_column(String(255))
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    size: Mapped[int] = mapped_column(Integer)
    apk_path: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(20), default=ScanStatus.queued.value)
    package: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    manifest_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    decompile_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    extraction_stats: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    progress: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    endpoints: Mapped[list[Endpoint]] = relationship(cascade="all, delete-orphan", passive_deletes=True)
    hosts: Mapped[list[Host]] = relationship(cascade="all, delete-orphan", passive_deletes=True)
    secrets: Mapped[list[Secret]] = relationship(cascade="all, delete-orphan", passive_deletes=True)
    findings: Mapped[list[Finding]] = relationship(cascade="all, delete-orphan", passive_deletes=True)
    check_runs: Mapped[list[CheckRun]] = relationship(cascade="all, delete-orphan", passive_deletes=True)

    def summary(self) -> ScanSummary:
        return ScanSummary(
            id=self.id,
            filename=self.filename,
            sha256=self.sha256,
            size=self.size,
            format="aab" if self.apk_path.endswith(".aab") else "apk",
            status=ScanStatus(self.status),
            package=self.package,
            created_at=self.created_at,
            finished_at=self.finished_at,
            error=self.error,
        )

    def detail(self) -> ScanDetail:
        return ScanDetail(
            **self.summary().model_dump(),
            progress=ScanProgress.model_validate(self.progress) if self.progress else None,
            manifest=ManifestReport.model_validate(self.manifest_json) if self.manifest_json else None,
            decompile=DecompileResult.model_validate(self.decompile_json) if self.decompile_json else None,
            extraction_stats=self.extraction_stats,
        )


def _scan_fk() -> Mapped[int]:
    return mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)


class Endpoint(Base):
    __tablename__ = "endpoints"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = _scan_fk()
    scheme: Mapped[str] = mapped_column(String(10))
    host: Mapped[str] = mapped_column(String(255), index=True)
    path: Mapped[str] = mapped_column(Text)
    method: Mapped[str] = mapped_column(String(10))
    query_params: Mapped[list] = mapped_column(JSON, default=list)
    auth_style: Mapped[str] = mapped_column(String(20))
    auth_evidence: Mapped[str | None] = mapped_column(Text, nullable=True)
    sources: Mapped[list] = mapped_column(JSON, default=list)
    likely_api: Mapped[bool] = mapped_column(Boolean, default=True)
    base_url_inferred: Mapped[bool] = mapped_column(Boolean, default=False)
    base_url_candidates: Mapped[list | None] = mapped_column(JSON, nullable=True, default=list)
    app_route: Mapped[bool | None] = mapped_column(Boolean, nullable=True, default=False)
    app_owned: Mapped[bool | None] = mapped_column(Boolean, nullable=True, default=False)
    occurrences: Mapped[list] = mapped_column(JSON, default=list)

    @classmethod
    def from_schema(cls, scan_id: int, ep: EndpointOut) -> Endpoint:
        return cls(scan_id=scan_id, **ep.model_dump(mode="json", exclude={"id", "category", "confidence"}))

    def to_schema(self) -> EndpointOut:
        return EndpointOut(
            id=self.id,
            scheme=self.scheme,
            host=self.host,
            path=self.path,
            method=self.method,
            query_params=self.query_params or [],
            auth_style=AuthStyle(self.auth_style),
            auth_evidence=self.auth_evidence,
            sources=self.sources or [],
            likely_api=self.likely_api,
            base_url_inferred=self.base_url_inferred,
            base_url_candidates=self.base_url_candidates or [],
            app_route=bool(self.app_route),
            app_owned=bool(self.app_owned),
            occurrences=[SourceLocation.model_validate(o) for o in self.occurrences or []],
        )


class Host(Base):
    __tablename__ = "hosts"
    __table_args__ = (UniqueConstraint("scan_id", "host"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = _scan_fk()
    host: Mapped[str] = mapped_column(String(255))
    schemes: Mapped[list] = mapped_column(JSON, default=list)
    endpoint_count: Mapped[int] = mapped_column(Integer, default=0)
    non_production: Mapped[bool] = mapped_column(Boolean, default=False)
    third_party: Mapped[bool | None] = mapped_column(Boolean, nullable=True, default=False)
    app_owned: Mapped[bool | None] = mapped_column(Boolean, nullable=True, default=False)
    verification: Mapped[str | None] = mapped_column(String(20), nullable=True)
    confirmed: Mapped[bool] = mapped_column(Boolean, default=False)
    confirmed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    def to_schema(self) -> HostOut:
        return HostOut(
            id=self.id,
            host=self.host,
            schemes=self.schemes or [],
            endpoint_count=self.endpoint_count,
            non_production=self.non_production,
            third_party=bool(self.third_party),
            app_owned=bool(self.app_owned),
            verification=self.verification,
            confirmed=self.confirmed,
            confirmed_at=self.confirmed_at,
        )


class Secret(Base):
    __tablename__ = "secrets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = _scan_fk()
    rule: Mapped[str] = mapped_column(String(64))
    title: Mapped[str] = mapped_column(String(255))
    severity: Mapped[str] = mapped_column(String(10))
    redacted: Mapped[str] = mapped_column(Text)
    fingerprint: Mapped[str] = mapped_column(String(64))
    entropy: Mapped[float] = mapped_column(Float)
    location: Mapped[dict] = mapped_column(JSON)

    @classmethod
    def from_schema(cls, scan_id: int, s: SecretFinding) -> Secret:
        return cls(scan_id=scan_id, **s.model_dump(mode="json", exclude={"confidence"}))

    def to_schema(self) -> SecretFinding:
        return SecretFinding(
            rule=self.rule,
            title=self.title,
            severity=Severity(self.severity),
            redacted=self.redacted,
            fingerprint=self.fingerprint,
            entropy=self.entropy,
            location=SourceLocation.model_validate(self.location),
        )


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = _scan_fk()
    source: Mapped[str] = mapped_column(String(10), index=True)
    rule_id: Mapped[str] = mapped_column(String(64))
    severity: Mapped[str] = mapped_column(String(10), index=True)
    title: Mapped[str] = mapped_column(String(255))
    description: Mapped[str] = mapped_column(Text)
    owasp: Mapped[str | None] = mapped_column(String(16), nullable=True)
    owasp_name: Mapped[str | None] = mapped_column(String(80), nullable=True)
    location: Mapped[str | None] = mapped_column(Text, nullable=True)
    endpoint: Mapped[str | None] = mapped_column(Text, nullable=True)
    evidence: Mapped[dict] = mapped_column(JSON, default=dict)
    recommendation: Mapped[str | None] = mapped_column(Text, nullable=True)
    check_run_id: Mapped[int | None] = mapped_column(
        ForeignKey("check_runs.id", ondelete="CASCADE"), nullable=True, index=True
    )

    @classmethod
    def from_schema(cls, scan_id: int, f: FindingOut) -> Finding:
        return cls(scan_id=scan_id, **f.model_dump(mode="json", exclude={"id", "key", "triage", "triage_note"}))

    def to_schema(self) -> FindingOut:
        return FindingOut(
            id=self.id,
            source=FindingSource(self.source),
            rule_id=self.rule_id,
            severity=Severity(self.severity),
            title=self.title,
            description=self.description,
            owasp=self.owasp,
            owasp_name=self.owasp_name,
            location=self.location,
            endpoint=self.endpoint,
            evidence=self.evidence or {},
            recommendation=self.recommendation,
            check_run_id=self.check_run_id,
        )


class FindingTriage(Base):
    """A reviewer's verdict on a finding. Keyed by app package and the finding's stable key,
    so it survives re-runs and carries over to new versions of the same app."""

    __tablename__ = "finding_triage"
    __table_args__ = (UniqueConstraint("package", "key"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    package: Mapped[str] = mapped_column(String(255), index=True)
    key: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(20))
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class VerifiedHost(Base):
    """Hosts whose ownership was proven (DNS TXT or .well-known file), shared by all scans."""

    __tablename__ = "verified_hosts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    host: Mapped[str] = mapped_column(String(255), unique=True)
    method: Mapped[str] = mapped_column(String(20))
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    verified_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class CheckRun(Base):
    __tablename__ = "check_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = _scan_fk()
    status: Mapped[str] = mapped_column(String(10), default=CheckRunStatus.queued.value)
    hosts: Mapped[list] = mapped_column(JSON, default=list)
    checks: Mapped[list] = mapped_column(JSON, default=list)
    config: Mapped[dict] = mapped_column(JSON, default=dict)  # never includes the auth header value
    requests_sent: Mapped[int] = mapped_column(Integer, default=0)
    findings_count: Mapped[int] = mapped_column(Integer, default=0)
    log: Mapped[list] = mapped_column(JSON, default=list)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    def to_schema(self) -> CheckRunOut:
        return CheckRunOut(
            id=self.id,
            scan_id=self.scan_id,
            status=CheckRunStatus(self.status),
            hosts=self.hosts or [],
            checks=self.checks or [],
            requests_sent=self.requests_sent,
            findings=self.findings_count,
            log=self.log or [],
            error=self.error,
            created_at=self.created_at,
            finished_at=self.finished_at,
        )
