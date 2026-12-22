"""Scan orchestration shared by the API and the CLI.

Stages: manifest analysis (androguard) -> decompilation (jadx) -> API and secret
extraction -> endpoint inventory. Active checks run separately, on request.
"""

from __future__ import annotations

import logging
import shutil
import time
from pathlib import Path
from typing import BinaryIO

from sqlalchemy.engine import Engine

from apkscope.analysis.decompiler import decompile
from apkscope.analysis.manifest import ManifestError, analyze_apk
from apkscope.config import Settings, get_settings
from apkscope.db import session_scope
from apkscope.extraction import Progress, extract
from apkscope.inventory import build_inventory, usable_bases
from apkscope.models import CheckRun, Endpoint, Finding, Host, Scan, Secret, utcnow
from apkscope.reporting import Report, build_report, static_findings
from apkscope.schemas import CheckRunStatus, DecompileResult, ScanDetail, ScanStatus
from apkscope.storage import safe_filename, store_apk

log = logging.getLogger("apkscope.pipeline")

PROGRESS_INTERVAL_SECONDS = 1.0
INTERRUPTED = "Interrupted: the server stopped while this was running. Click Re-run to start it again."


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

    started = time.monotonic()

    def stage(status: ScanStatus, **fields) -> None:
        log.info("scan %s: %s (%.1fs)", scan_id, status.value, time.monotonic() - started)
        _set(engine, scan_id, status=status.value, progress={"stage": status.value, "updated_at": _now_iso()}, **fields)

    try:
        stage(ScanStatus.analyzing, error=None)
        manifest = analyze_apk(apk_path)
        _set(engine, scan_id, package=manifest.package, manifest_json=manifest.model_dump(mode="json"))
        log.info("scan %s: manifest read, package %s", scan_id, manifest.package)

        result: DecompileResult | None = None
        if do_decompile:
            stage(ScanStatus.decompiling)
            out_dir = settings.decompiled_dir / str(scan_id)
            if out_dir.exists():
                shutil.rmtree(out_dir)
            result = decompile(apk_path, out_dir, settings)
            _set(engine, scan_id, decompile_json=result.model_dump(mode="json"))
            log.info(
                "scan %s: jadx finished in %.0fs, %d Java files (ok=%s)",
                scan_id, result.duration_seconds or 0, result.java_files, result.ok,
            )

        stage(ScanStatus.extracting)
        run_extraction(scan_id, apk_path, result, engine=engine, settings=settings)

        _set(engine, scan_id, status=ScanStatus.done.value, finished_at=utcnow(), progress=None)
        log.info("scan %s: done in %.1fs", scan_id, time.monotonic() - started)
    except ManifestError as exc:
        log.warning("scan %s failed: %s", scan_id, exc)
        _set(engine, scan_id, status=ScanStatus.failed.value, error=str(exc), finished_at=utcnow(), progress=None)
    except BaseException as exc:  # noqa: BLE001 - surface anything unexpected on the scan
        log.exception("scan %s failed", scan_id)
        _set(engine, scan_id, status=ScanStatus.failed.value, error=f"{type(exc).__name__}: {exc}",
             finished_at=utcnow(), progress=None)
        if not isinstance(exc, Exception):
            raise  # KeyboardInterrupt / SystemExit: record it, then let it stop the process

    return get_scan_detail(scan_id, engine=engine)


def run_extraction(
    scan_id: int,
    apk_path: Path,
    decompiled: DecompileResult | None,
    *,
    engine: Engine | None = None,
    settings: Settings | None = None,
) -> None:
    """Extract API calls and secrets, build the inventory and replace the scan's rows.

    Without jadx output this still covers JS bundles, which live in the APK itself.
    """
    sources = Path(decompiled.sources_dir) if decompiled and decompiled.sources_dir else None
    resources = Path(decompiled.resources_dir) if decompiled and decompiled.resources_dir else None
    settings = settings or get_settings()
    last = 0.0

    def on_progress(p: Progress) -> None:
        nonlocal last
        now = time.monotonic()
        if now - last < PROGRESS_INTERVAL_SECONDS and p.done != p.total:
            return
        last = now
        _set(engine, scan_id, progress={"stage": p.stage, "done": p.done, "total": p.total,
                                         "current": p.current, "updated_at": _now_iso()})

    ex = extract(
        sources_dir=sources,
        resources_dir=resources,
        apk_path=apk_path,
        max_file_bytes=int(settings.max_source_file_mb * 1024 * 1024),
        max_bundle_bytes=int(settings.max_bundle_mb * 1024 * 1024),
        timeout_seconds=settings.extraction_timeout_seconds or None,
        on_progress=on_progress,
    )
    _set(engine, scan_id, progress={"stage": "inventory", "updated_at": _now_iso()})
    t0 = time.monotonic()
    link_hosts, link_paths, names = _app_links(scan_id, engine)
    endpoints, hosts = build_inventory(ex, app_link_hosts=link_hosts, app_link_paths=link_paths, app_names=names)
    log.info("scan %s: inventory built in %.1fs, %d endpoints on %d hosts", scan_id, time.monotonic() - t0, len(endpoints), len(hosts))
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
                     non_production=h.non_production, third_party=h.third_party, app_owned=h.app_owned,
                     confirmed=was_confirmed, confirmed_at=when)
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
            "java_files_total": ex.java_files_total,
            "java_files_scanned": ex.java_files_total - sum(ex.java_files_library.values())
            - sum(1 for f in ex.skipped_large if f.startswith("sources/")),
            "java_files_library": sum(ex.java_files_library.values()),
            "java_library_packages": dict(list(ex.java_files_library.items())[:15]),
            "files_skipped_large": len(ex.skipped_large),
            "skipped_large": ex.skipped_large[:50],
            "truncated": ex.truncated,
            "calls": len(ex.calls),
            "endpoints": len(endpoints),
            "likely_api_endpoints": sum(1 for e in endpoints if e.likely_api),
            "hosts": len(hosts),
            "secrets": len(ex.secrets),
            "base_urls": sorted({b.url for b in usable_bases(ex.base_urls)}),
            "global_auth_hints": ex.global_auth_hints,
        }


def _app_links(scan_id: int, engine: Engine | None) -> tuple[list[str], list[str], set[str]]:
    """(hosts of verified https deep links, e.g. edu.example.in; paths of all deep links,
    e.g. /experiments; tokens of the app's package and label)."""
    from apkscope.hosts import app_name_tokens

    from urllib.parse import urlsplit

    with session_scope(engine) as s:
        scan = s.get(Scan, scan_id)
        manifest = scan.detail().manifest if scan else None
    hosts: list[str] = []
    paths: list[str] = []
    for link in manifest.deep_links if manifest else []:
        parts = urlsplit(link.url)
        if link.auto_verify and parts.scheme == "https" and parts.hostname and "*" not in parts.hostname:
            if parts.hostname not in hosts:
                hosts.append(parts.hostname)
        path = parts.path.split("*", 1)[0].rstrip("/.")
        if path and path not in paths:
            paths.append(path)
    names = app_name_tokens(manifest.package, manifest.app_label) if manifest else set()
    return hosts, paths, names


def _now_iso() -> str:
    return utcnow().isoformat()


def recover_interrupted(*, engine: Engine | None = None) -> int:
    """Mark scans and check runs left running by a previous server process as failed.

    Background work dies with the server, so anything still "running" at startup will
    never finish on its own. Returns how many rows were changed.
    """
    busy = [ScanStatus.queued.value, ScanStatus.analyzing.value, ScanStatus.decompiling.value, ScanStatus.extracting.value]
    changed = 0
    with session_scope(engine) as s:
        for scan in s.query(Scan).filter(Scan.status.in_(busy)):
            scan.status, scan.error, scan.finished_at, scan.progress = ScanStatus.failed.value, INTERRUPTED, utcnow(), None
            changed += 1
        for run in s.query(CheckRun).filter(CheckRun.status.in_([CheckRunStatus.queued.value, CheckRunStatus.running.value])):
            run.status, run.error, run.finished_at = CheckRunStatus.failed.value, INTERRUPTED, utcnow()
            changed += 1
    if changed:
        log.warning("marked %d interrupted scan(s)/check run(s) as failed", changed)
    return changed


def get_scan_detail(scan_id: int, *, engine: Engine | None = None) -> ScanDetail:
    with session_scope(engine) as s:
        scan = s.get(Scan, scan_id)
        if scan is None:
            raise LookupError(f"scan {scan_id} not found")
        from apkscope.triage import summarize

        summary = summarize(s, scan)
        return scan.detail().model_copy(
            update={k: getattr(summary, k) for k in ("version_name", "app_label", "severity_counts", "risk_score", "endpoint_count")}
        )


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
        from apkscope.triage import scan_findings

        return build_report(
            get_scan_detail(scan_id, engine=engine),
            hosts=[h.to_schema() for h in scan.hosts],
            endpoints=[e.to_schema() for e in scan.endpoints],
            secrets=[x.to_schema() for x in scan.secrets],
            findings=scan_findings(s, scan),
            check_runs=[r.to_schema() for r in sorted(scan.check_runs, key=lambda r: r.id)],
        )
