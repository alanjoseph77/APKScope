from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import select
from sqlalchemy.engine import Engine

from apkscope.api.deps import engine_dep
from apkscope.db import session_scope
from apkscope.models import Finding, Scan
from apkscope.pipeline import get_report
from apkscope.reporting import Report, sort_findings
from apkscope.reporting.pdf import render_pdf
from apkscope.schemas import FindingOut, FindingSource, Severity, TriageRequest
from apkscope.triage import apply_triage, set_triage, triage_map

router = APIRouter(prefix="/api/scans/{scan_id}", tags=["findings & reports"])


@router.get("/findings", response_model=list[FindingOut])
def list_findings(
    scan_id: int,
    source: FindingSource | None = None,
    severity: Severity | None = None,
    owasp: str | None = Query(None, description="e.g. API8:2023"),
    engine: Engine = Depends(engine_dep),
) -> list[FindingOut]:
    with session_scope(engine) as s:
        if s.get(Scan, scan_id) is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, f"scan {scan_id} not found")
        stmt = select(Finding).where(Finding.scan_id == scan_id)
        if source:
            stmt = stmt.where(Finding.source == source.value)
        if severity:
            stmt = stmt.where(Finding.severity == severity.value)
        if owasp:
            stmt = stmt.where(Finding.owasp == owasp)
        scan = s.get(Scan, scan_id)
        return sort_findings(apply_triage([f.to_schema() for f in s.scalars(stmt)], triage_map(s, scan.package)))


@router.put("/findings/{key}/triage", response_model=FindingOut)
def triage_finding(scan_id: int, key: str, body: TriageRequest, engine: Engine = Depends(engine_dep)) -> FindingOut:
    """Mark a finding confirmed, accepted, false positive, fixed or open again. The verdict
    is remembered for this app (by package name) across re-runs and new versions."""
    with session_scope(engine) as s:
        scan = s.get(Scan, scan_id)
        if scan is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, f"scan {scan_id} not found")
        try:
            return set_triage(s, scan, key, body.status, body.note)
        except LookupError as exc:
            raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc


def _report(scan_id: int, engine: Engine) -> Report:
    try:
        return get_report(scan_id, engine=engine)
    except LookupError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc


def _filename(report: Report, ext: str) -> str:
    base = (report.scan.package or report.scan.filename.rsplit(".", 1)[0]).replace('"', "")
    return f"apkscope-{base}-{report.scan.id}.{ext}"


@router.get("/report.json", response_model=Report)
def report_json(scan_id: int, download: bool = True, engine: Engine = Depends(engine_dep)) -> Response:
    report = _report(scan_id, engine)
    headers = {"Content-Disposition": f'attachment; filename="{_filename(report, "json")}"'} if download else {}
    return Response(report.model_dump_json(indent=2), media_type="application/json", headers=headers)


@router.get("/report.pdf", response_class=Response, responses={200: {"content": {"application/pdf": {}}}})
def report_pdf(scan_id: int, engine: Engine = Depends(engine_dep)) -> Response:
    report = _report(scan_id, engine)
    return Response(
        render_pdf(report),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{_filename(report, "pdf")}"'},
    )
