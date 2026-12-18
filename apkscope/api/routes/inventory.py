from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.engine import Engine

from apkscope.api.deps import engine_dep
from apkscope.db import session_scope
from apkscope.models import Endpoint, Host, Scan, Secret
from apkscope.schemas import AuthStyle, EndpointOut, HostOut, SecretFinding

router = APIRouter(prefix="/api/scans/{scan_id}", tags=["inventory"])


def _require_scan(s, scan_id: int) -> Scan:
    scan = s.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"scan {scan_id} not found")
    return scan


@router.get("/endpoints", response_model=list[EndpointOut])
def list_endpoints(
    scan_id: int,
    host: str | None = Query(None, description="Exact host"),
    method: str | None = Query(None, description="GET, POST, ... or UNKNOWN"),
    auth: AuthStyle | None = Query(None, description="Guessed auth style"),
    source: str | None = Query(None, description="retrofit, okhttp, volley, js-fetch, js-axios, url-literal ..."),
    likely_api: bool | None = Query(None, description="Hide plain links with likely_api=true"),
    q: str | None = Query(None, description="Substring of host or path"),
    engine: Engine = Depends(engine_dep),
) -> list[EndpointOut]:
    with session_scope(engine) as s:
        _require_scan(s, scan_id)
        stmt = select(Endpoint).where(Endpoint.scan_id == scan_id)
        if host:
            stmt = stmt.where(Endpoint.host == host.lower())
        if method:
            stmt = stmt.where(Endpoint.method == method.upper())
        if auth:
            stmt = stmt.where(Endpoint.auth_style == auth.value)
        if likely_api is not None:
            stmt = stmt.where(Endpoint.likely_api == likely_api)
        if q:
            like = f"%{q.lower()}%"
            stmt = stmt.where((Endpoint.host.like(like)) | (Endpoint.path.like(like)))
        rows = [e.to_schema() for e in s.scalars(stmt.order_by(Endpoint.host, Endpoint.path))]
    if source:
        rows = [r for r in rows if source in r.sources]
    return rows


@router.get("/hosts", response_model=list[HostOut])
def list_hosts(scan_id: int, engine: Engine = Depends(engine_dep)) -> list[HostOut]:
    with session_scope(engine) as s:
        _require_scan(s, scan_id)
        return [h.to_schema() for h in s.scalars(select(Host).where(Host.scan_id == scan_id).order_by(Host.endpoint_count.desc(), Host.host))]


@router.get("/secrets", response_model=list[SecretFinding])
def list_secrets(scan_id: int, engine: Engine = Depends(engine_dep)) -> list[SecretFinding]:
    with session_scope(engine) as s:
        _require_scan(s, scan_id)
        return [x.to_schema() for x in s.scalars(select(Secret).where(Secret.scan_id == scan_id).order_by(Secret.id))]
