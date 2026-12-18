"""Scan orchestration shared by the API and the CLI.

Feature 1 stages: manifest analysis (androguard) -> decompilation (jadx).
Later features add: API extraction -> endpoint inventory -> report.
"""

from __future__ import annotations

import logging
import shutil
from pathlib import Path
from typing import BinaryIO

from sqlalchemy.engine import Engine

from apkscope.analysis.decompiler import decompile
from apkscope.analysis.manifest import ManifestError, analyze_apk
from apkscope.config import Settings, get_settings
from apkscope.db import session_scope
from apkscope.models import Scan, utcnow
from apkscope.schemas import ScanDetail, ScanStatus
from apkscope.storage import safe_filename, store_apk

log = logging.getLogger(__name__)


def create_scan(
    src: BinaryIO, filename: str | None, *, engine: Engine | None = None, settings: Settings | None = None
) -> Scan:
    settings = settings or get_settings()
    path, digest, size = store_apk(src, settings.uploads_dir, settings.max_upload_mb * 1024 * 1024)
    with session_scope(engine) as s:
        scan = Scan(
            filename=safe_filename(filename),
            sha256=digest,
            size=size,
            apk_path=str(path),
            status=ScanStatus.queued.value,
        )
        s.add(scan)
        s.flush()
        s.refresh(scan)
        return scan


def _set(engine: Engine | None, scan_id: int, **fields) -> None:
    with session_scope(engine) as s:
        scan = s.get(Scan, scan_id)
        if scan is None:
            raise LookupError(f"scan {scan_id} not found")
        for k, v in fields.items():
            setattr(scan, k, v)


def run_scan(
    scan_id: int,
    *,
    do_decompile: bool = True,
    engine: Engine | None = None,
    settings: Settings | None = None,
) -> ScanDetail:
    settings = settings or get_settings()
    with session_scope(engine) as s:
        scan = s.get(Scan, scan_id)
        if scan is None:
            raise LookupError(f"scan {scan_id} not found")
        apk_path = Path(scan.apk_path)

    try:
        _set(engine, scan_id, status=ScanStatus.analyzing.value, error=None)
        manifest = analyze_apk(apk_path)
        _set(engine, scan_id, package=manifest.package, manifest_json=manifest.model_dump(mode="json"))

        if do_decompile:
            _set(engine, scan_id, status=ScanStatus.decompiling.value)
            out_dir = settings.decompiled_dir / str(scan_id)
            if out_dir.exists():
                shutil.rmtree(out_dir)
            result = decompile(apk_path, out_dir, settings)
            _set(engine, scan_id, decompile_json=result.model_dump(mode="json"))

        _set(engine, scan_id, status=ScanStatus.done.value, finished_at=utcnow())
    except ManifestError as exc:
        _set(engine, scan_id, status=ScanStatus.failed.value, error=str(exc), finished_at=utcnow())
    except Exception as exc:  # noqa: BLE001 - surface anything unexpected on the scan
        log.exception("scan %s failed", scan_id)
        _set(engine, scan_id, status=ScanStatus.failed.value, error=f"{type(exc).__name__}: {exc}", finished_at=utcnow())

    return get_scan_detail(scan_id, engine=engine)


def get_scan_detail(scan_id: int, *, engine: Engine | None = None) -> ScanDetail:
    with session_scope(engine) as s:
        scan = s.get(Scan, scan_id)
        if scan is None:
            raise LookupError(f"scan {scan_id} not found")
        return scan.detail()


def delete_scan(scan_id: int, *, engine: Engine | None = None, settings: Settings | None = None) -> bool:
    settings = settings or get_settings()
    with session_scope(engine) as s:
        scan = s.get(Scan, scan_id)
        if scan is None:
            return False
        apk_path, sha = Path(scan.apk_path), scan.sha256
        s.delete(scan)
        s.flush()
        still_used = s.query(Scan).filter(Scan.sha256 == sha).count() > 0
    shutil.rmtree(settings.decompiled_dir / str(scan_id), ignore_errors=True)
    if not still_used:
        apk_path.unlink(missing_ok=True)
    return True
