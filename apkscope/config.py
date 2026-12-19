"""Runtime settings. Every value can be overridden with an APKSCOPE_* env var."""

from __future__ import annotations

import shutil
from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="APKSCOPE_", env_file=".env", extra="ignore")

    data_dir: Path = Path("./data")
    """Uploaded APKs, jadx output and the SQLite database live here."""

    database_url: str | None = None
    """Defaults to sqlite:///<data_dir>/apkscope.db."""

    jadx_path: str = "jadx"
    """Executable name or absolute path of the jadx CLI."""

    jadx_timeout_seconds: int = 900
    jadx_threads: int = 4
    jadx_extra_args: list[str] = []

    max_upload_mb: int = 300

    max_source_file_mb: float = 2
    """Decompiled Java files and resources above this are skipped (generated tables, not API code)."""

    max_bundle_mb: float = 64
    """JS / Hermes bundles above this are skipped."""

    extraction_timeout_seconds: int = 1800
    """Stop extraction after this long and keep partial results. 0 disables the limit."""

    log_level: str = "INFO"

    frontend_dir: Path = Path(__file__).resolve().parent.parent / "frontend" / "dist"
    """Built dashboard (npm run build). Served at / when it exists."""

    @property
    def uploads_dir(self) -> Path:
        return self.data_dir / "uploads"

    @property
    def decompiled_dir(self) -> Path:
        return self.data_dir / "decompiled"

    @property
    def resolved_database_url(self) -> str:
        return self.database_url or f"sqlite:///{(self.data_dir / 'apkscope.db').resolve()}"

    def resolved_jadx(self) -> str | None:
        """Absolute path to jadx, or None if it cannot be found."""
        return shutil.which(self.jadx_path)

    def ensure_dirs(self) -> None:
        for d in (self.data_dir, self.uploads_dir, self.decompiled_dir):
            d.mkdir(parents=True, exist_ok=True)


@lru_cache
def get_settings() -> Settings:
    return Settings()
