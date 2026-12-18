"""ORM tables. Feature 1 needs only Scan; endpoints and findings come later."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import JSON, DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from apkscope.db import Base
from apkscope.schemas import (
    DecompileResult,
    ManifestReport,
    ScanDetail,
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
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    def summary(self) -> ScanSummary:
        return ScanSummary(
            id=self.id,
            filename=self.filename,
            sha256=self.sha256,
            size=self.size,
            status=ScanStatus(self.status),
            package=self.package,
            created_at=self.created_at,
            finished_at=self.finished_at,
            error=self.error,
        )

    def detail(self) -> ScanDetail:
        return ScanDetail(
            **self.summary().model_dump(),
            manifest=ManifestReport.model_validate(self.manifest_json) if self.manifest_json else None,
            decompile=DecompileResult.model_validate(self.decompile_json) if self.decompile_json else None,
        )
