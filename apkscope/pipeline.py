"""Scan orchestration shared by the API and the CLI.

Stages: manifest analysis (androguard) -> decompilation (jadx) -> API and secret
extraction -> endpoint inventory. Active checks run separately, on request.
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
from apkscope.extraction import extract
from apkscope.inventory import build_inventory
from apkscope.models import Endpoint, Finding, Host, Scan, Secret, utcnow
from apkscope.reporting import Report, build_report, static_findings
from apkscope.schemas import DecompileResult, ScanDetail, ScanStatus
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

        result: DecompileResult | None = None
        if do_decompile:
            _set(engine, scan_id, status=ScanStatus.decompiling.value)
            out_dir = settings.decompiled_dir / str(scan_id)
            if out_dir.exists():
                shutil.rmtree(out_dir)
            result = decompile(apk_path, out_dir, settings)
            _set(engine, scan_id, decompile_json=result.model_dump(mode="json"))

        _set(engine, scan_id, status=ScanStatus.extracting.value)
        run_extraction(scan_id, apk_path, result, engine=engine)

        _set(engine, scan_id, status=ScanStatus.done.value, finished_at=utcnow())
    except ManifestError as exc:
        _set(engine, scan_id, status=ScanStatus.failed.value, error=str(exc), finished_at=utcnow())
    except Exception as exc:  # noqa: BLE001 - surface anything unexpected on the scan
        log.exception("scan %s failed", scan_id)
        _set(engine, scan_id, status=ScanStatus.failed.value, error=f"{type(exc).__name__}: {exc}", finished_at=utcnow())

    return get_scan_detail(scan_id, engine=engine)


def run_extraction(
    scan_id: int, apk_path: Path, decompiled: DecompileResult | None, *, engine: Engine | None = None
) -> None:
    """Extract API calls and secrets, build the inventory and replace the scan's rows.

    Without jadx output this still covers JS bundles, which live in the APK itself.
    """
    sources = Path(decompiled.sources_dir) if decompiled and decompiled.sources_dir else None
    resources = Path(decompiled.resources_dir) if decompiled and decompiled.resources_dir else None
    ex = extract(sources_dir=sources, resources_dir=resources, apk_path=apk_path)
    endpoints, hosts = build_inventory(ex)
    with session_scope(engine) as s:
        scan = s.get(Scan, scan_id)
        confirmed = {h.host: (h.confirmed, h.confirmed_at) for h in scan.hosts}
        scan.endpoints.clear()
        scan.hosts.clear()
        scan.secrets.clear()
        s.flush()
        scan.endpoints.extend(Endpoint.from_schema(scan_id, ep) for ep in endpoints)
        for h in hosts:
            was_confirmed, when = confirmed.get(h.host, (False, None))
            scan.hosts.append(
                Host(scan_id=scan_id, host=h.host, schemes=h.schemes, endpoint_count=h.endpoint_count,
                     non_production=h.non_production, confirmed=was_confirmed, confirmed_at=when)
            )
        scan.secrets.extend(Secret.from_schema(scan_id, sec) for sec in ex.secrets)
        s.flush()

        # Static findings are rebuilt on every run; active findings are kept.
        for f in list(scan.findings):
            if f.source == "static":
                scan.findings.remove(f)
        s.flush()
        manifest = scan.detail().manifest
        scan.findings.extend(
            Finding.from_schema(scan_id, f)
            for f in static_findings(manifest, ex.secrets, endpoints, [h.to_schema() for h in scan.hosts])
        )
        scan.extraction_stats = {
            "files_scanned": ex.files_scanned,
            "calls": len(ex.calls),
            "endpoints": len(endpoints),
            "likely_api_endpoints": sum(1 for e in endpoints if e.likely_api),
            "hosts": len(hosts),
            "secrets": len(ex.secrets),
            "base_urls": sorted({b.url for b in ex.base_urls}),
            "global_auth_hints": ex.global_auth_hints,
        }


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


def get_inventory(scan_id: int, *, engine: Engine | None = None):
    """(endpoints, hosts, secrets) for a scan, as schemas."""
    with session_scope(engine) as s:
        scan = s.get(Scan, scan_id)
        if scan is None:
            raise LookupError(f"scan {scan_id} not found")
        return (
            [e.to_schema() for e in scan.endpoints],
            [h.to_schema() for h in scan.hosts],
            [x.to_schema() for x in scan.secrets],
        )


def get_report(scan_id: int, *, engine: Engine | None = None) -> Report:
    with session_scope(engine) as s:
        scan = s.get(Scan, scan_id)
        if scan is None:
            raise LookupError(f"scan {scan_id} not found")
        return build_report(
            scan.detail(),
            hosts=[h.to_schema() for h in scan.hosts],
            endpoints=[e.to_schema() for e in scan.endpoints],
            secrets=[x.to_schema() for x in scan.secrets],
            findings=[f.to_schema() for f in scan.findings],
            check_runs=[r.to_schema() for r in sorted(scan.check_runs, key=lambda r: r.id)],
        )
