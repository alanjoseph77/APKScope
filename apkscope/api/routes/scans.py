from __future__ import annotations

from fastapi import APIRouter, BackgroundTasks, Depends, File, HTTPException, Query, UploadFile, status
from sqlalchemy import select
from sqlalchemy.engine import Engine

from apkscope.api.deps import engine_dep
from apkscope.db import session_scope
from apkscope.models import Scan
from apkscope.pipeline import create_scan, delete_scan, get_scan_detail, run_scan
from apkscope.schemas import ManifestReport, ScanComparison, ScanDetail, ScanSummary
from apkscope.storage import UploadError
from apkscope.triage import compare, summarize

router = APIRouter(prefix="/api/scans", tags=["scans"])


@router.post("", response_model=ScanSummary, status_code=status.HTTP_202_ACCEPTED)
def upload_apk(
    background: BackgroundTasks,
    file: UploadFile = File(..., description="The .apk or .aab (Android App Bundle) to analyse"),
    decompile: bool = Query(True, description="Run jadx after manifest analysis"),
    engine: Engine = Depends(engine_dep),
) -> ScanSummary:
    try:
        scan = create_scan(file.file, file.filename, engine=engine)
    except UploadError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    background.add_task(run_scan, scan.id, do_decompile=decompile, engine=engine)
    return scan.summary()


@router.get("", response_model=list[ScanSummary])
def list_scans(engine: Engine = Depends(engine_dep)) -> list[ScanSummary]:
    with session_scope(engine) as s:
        return [summarize(s, x) for x in s.scalars(select(Scan).order_by(Scan.id.desc()))]


@router.get("/{scan_id}/compare/{other_id}", response_model=ScanComparison)
def compare_scans(scan_id: int, other_id: int, engine: Engine = Depends(engine_dep)) -> ScanComparison:
    """What changed from scan `other_id` (older) to scan `scan_id` (newer)."""
    with session_scope(engine) as s:
        head, base = s.get(Scan, scan_id), s.get(Scan, other_id)
        if head is None or base is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "scan not found")
        if head.status != "done" or base.status != "done":
            raise HTTPException(status.HTTP_409_CONFLICT, "both scans must be finished")
        return compare(s, base, head)


@router.get("/{scan_id}", response_model=ScanDetail)
def scan_detail(scan_id: int, engine: Engine = Depends(engine_dep)) -> ScanDetail:
    try:
        return get_scan_detail(scan_id, engine=engine)
    except LookupError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc


@router.get("/{scan_id}/manifest", response_model=ManifestReport)
def scan_manifest(scan_id: int, engine: Engine = Depends(engine_dep)) -> ManifestReport:
    detail = scan_detail(scan_id, engine)
    if detail.manifest is None:
        raise HTTPException(status.HTTP_409_CONFLICT, f"manifest not ready (status: {detail.status.value})")
    return detail.manifest


@router.post("/{scan_id}/rerun", response_model=ScanSummary, status_code=status.HTTP_202_ACCEPTED)
def rerun(
    scan_id: int,
    background: BackgroundTasks,
    decompile: bool = Query(True),
    engine: Engine = Depends(engine_dep),
) -> ScanSummary:
    detail = scan_detail(scan_id, engine)
    background.add_task(run_scan, scan_id, do_decompile=decompile, engine=engine)
    return ScanSummary(**detail.model_dump(include=set(ScanSummary.model_fields)))


@router.delete("/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove(scan_id: int, engine: Engine = Depends(engine_dep)) -> None:
    if not delete_scan(scan_id, engine=engine):
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"scan {scan_id} not found")
