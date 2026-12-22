from __future__ import annotations

from dataclasses import asdict

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.engine import Engine

from apkscope.api.deps import engine_dep
from apkscope.checks import NotConfirmedError, NotVerifiedError
from apkscope.checks.service import execute_run, get_run, host_challenge, set_host_confirmation, start_run
from apkscope.checks.verify import is_exempt
from apkscope.db import session_scope
from apkscope.models import CheckRun
from apkscope.schemas import CheckRunOut, CheckRunRequest, HostOut

router = APIRouter(prefix="/api/scans/{scan_id}", tags=["active checks"])


class ConfirmRequest(BaseModel):
    confirmed: bool = True
    authorised: bool = Field(
        False, description="Must be true to confirm: you own this host or are authorised to test it"
    )


@router.post("/hosts/{host_id}/confirm", response_model=HostOut)
def confirm_host(scan_id: int, host_id: int, body: ConfirmRequest, engine: Engine = Depends(engine_dep)) -> HostOut:
    if body.confirmed and not body.authorised:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "Confirming a host requires authorised=true: only test hosts you own or are authorised to test.",
        )
    try:
        return set_host_confirmation(scan_id, host_id, body.confirmed, engine=engine)
    except LookupError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
    except NotVerifiedError as exc:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            {"message": str(exc), "challenge": asdict(exc.challenge)},
        ) from exc


@router.get("/hosts/{host_id}/verification")
def host_verification(scan_id: int, host_id: int, engine: Engine = Depends(engine_dep)) -> dict:
    """How to prove ownership of this host: a DNS TXT record or a .well-known file."""
    try:
        c = host_challenge(scan_id, host_id, engine=engine)
    except LookupError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
    return {**asdict(c), "exempt": is_exempt(c.host)}


@router.post("/checks", response_model=CheckRunOut, status_code=status.HTTP_202_ACCEPTED)
def run_active_checks(
    scan_id: int, req: CheckRunRequest, background: BackgroundTasks, engine: Engine = Depends(engine_dep)
) -> CheckRunOut:
    """Start active checks. Only confirmed hosts are accepted; nothing runs until this call."""
    try:
        run = start_run(scan_id, req, engine=engine)
    except NotConfirmedError as exc:
        raise HTTPException(status.HTTP_403_FORBIDDEN, str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc
    background.add_task(execute_run, run.id, req, engine=engine)
    return run


@router.get("/checks", response_model=list[CheckRunOut])
def list_runs(scan_id: int, engine: Engine = Depends(engine_dep)) -> list[CheckRunOut]:
    with session_scope(engine) as s:
        return [r.to_schema() for r in s.scalars(select(CheckRun).where(CheckRun.scan_id == scan_id).order_by(CheckRun.id.desc()))]


@router.get("/checks/{run_id}", response_model=CheckRunOut)
def run_detail(scan_id: int, run_id: int, engine: Engine = Depends(engine_dep)) -> CheckRunOut:
    try:
        run = get_run(run_id, engine=engine)
    except LookupError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
    if run.scan_id != scan_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"check run {run_id} not found")
    return run

