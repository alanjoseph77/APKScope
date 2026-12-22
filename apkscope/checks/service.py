"""Database side of active checks: confirming hosts, starting and executing runs."""

from __future__ import annotations

import logging
from collections import defaultdict

import httpx
from sqlalchemy import select
from sqlalchemy.engine import Engine

from apkscope.checks import NotConfirmedError, NotVerifiedError, run_checks
from apkscope.checks import verify as verification
from apkscope.checks.http import parse_auth_header
from apkscope.db import session_scope
from apkscope.models import CheckRun, Finding, Host, Scan, VerifiedHost, utcnow
from apkscope.schemas import CheckRunOut, CheckRunRequest, CheckRunStatus, HostOut

log = logging.getLogger(__name__)


def ownership_proof(name: str, *, engine: Engine | None = None) -> str:
    """Prove the user controls `name` (see checks/verify.py) and remember it for 30 days.
    Returns the method. Raises NotVerifiedError with the challenge to show."""
    name = name.lower()
    with session_scope(engine) as s:
        known = s.scalar(select(VerifiedHost).where(VerifiedHost.host == name))
        if known is not None:
            when = known.verified_at if known.verified_at.tzinfo else known.verified_at.replace(tzinfo=utcnow().tzinfo)
            if utcnow() - when < verification.VERIFICATION_VALID_FOR:
                return known.method
    result = verification.verify(name)
    if not result.ok:
        raise NotVerifiedError(result.detail, verification.challenge(name))
    with session_scope(engine) as s:
        known = s.scalar(select(VerifiedHost).where(VerifiedHost.host == name))
        if known is None:
            s.add(VerifiedHost(host=name, method=result.method, detail=result.detail))
        else:
            known.method, known.detail, known.verified_at = result.method, result.detail, utcnow()
    return result.method


def set_host_confirmation(scan_id: int, host_id: int, confirmed: bool, *, engine: Engine | None = None) -> HostOut:
    """Confirm a host for active checks. Confirming requires proof of ownership."""
    with session_scope(engine) as s:
        host = s.get(Host, host_id)
        if host is None or host.scan_id != scan_id:
            raise LookupError(f"host {host_id} not found in scan {scan_id}")
        name = host.host
    method = ownership_proof(name, engine=engine) if confirmed else None
    with session_scope(engine) as s:
        host = s.get(Host, host_id)
        host.confirmed = confirmed
        host.confirmed_at = utcnow() if confirmed else None
        host.verification = method
        s.flush()
        return host.to_schema()


def host_challenge(scan_id: int, host_id: int, *, engine: Engine | None = None) -> verification.Challenge:
    with session_scope(engine) as s:
        host = s.get(Host, host_id)
        if host is None or host.scan_id != scan_id:
            raise LookupError(f"host {host_id} not found in scan {scan_id}")
        return verification.challenge(host.host)


def find_host(scan_id: int, name: str, *, engine: Engine | None = None) -> HostOut:
    with session_scope(engine) as s:
        host = s.scalar(select(Host).where(Host.scan_id == scan_id, Host.host == name.lower()))
        if host is None:
            raise LookupError(f"host {name} not found in scan {scan_id}")
        return host.to_schema()


def start_run(scan_id: int, req: CheckRunRequest, *, engine: Engine | None = None) -> CheckRunOut:
    """Validate the request and record a queued run. Raises NotConfirmedError/LookupError/ValueError."""
    parse_auth_header(req.auth_header)  # fail early on a malformed header
    with session_scope(engine) as s:
        scan = s.get(Scan, scan_id)
        if scan is None:
            raise LookupError(f"scan {scan_id} not found")
        hosts = {h.id: h for h in scan.hosts}
        missing = [i for i in req.host_ids if i not in hosts]
        if missing:
            raise LookupError(f"hosts not in this scan: {missing}")
        unconfirmed = [hosts[i].host for i in req.host_ids if not hosts[i].confirmed]
        if unconfirmed:
            raise NotConfirmedError(
                "confirm these hosts first (you must be authorised to test them): " + ", ".join(unconfirmed)
            )
        run = CheckRun(
            scan_id=scan_id,
            hosts=[hosts[i].host for i in req.host_ids],
            checks=list(req.checks),
            config={**req.model_dump(exclude={"auth_header"}), "auth_header_set": bool(req.auth_header)},
        )
        s.add(run)
        s.flush()
        return run.to_schema()


def execute_run(
    run_id: int, req: CheckRunRequest, *, engine: Engine | None = None, transport: httpx.BaseTransport | None = None
) -> CheckRunOut:
    with session_scope(engine) as s:
        run = s.get(CheckRun, run_id)
        run.status = CheckRunStatus.running.value
        scan = s.get(Scan, run.scan_id)
        wanted = set(run.hosts)
        confirmed = {h.host for h in scan.hosts if h.confirmed and h.host in wanted}
        by_host = defaultdict(list)
        for ep in scan.endpoints:
            if ep.host in wanted and ep.likely_api:
                by_host[ep.host].append(ep.to_schema())
        for h in wanted:
            by_host.setdefault(h, [])
        scan_id = scan.id
    try:
        findings, run_log, sent = run_checks(req, dict(by_host), confirmed_hosts=confirmed, run_id=run_id, transport=transport)
        with session_scope(engine) as s:
            run = s.get(CheckRun, run_id)
            s.add_all(Finding.from_schema(scan_id, f) for f in findings)
            run.status = CheckRunStatus.done.value
            run.requests_sent, run.findings_count, run.log = sent, len(findings), run_log
            run.finished_at = utcnow()
    except Exception as exc:  # noqa: BLE001 - record any failure on the run
        log.exception("check run %s failed", run_id)
        with session_scope(engine) as s:
            run = s.get(CheckRun, run_id)
            run.status = CheckRunStatus.failed.value
            run.error = f"{type(exc).__name__}: {exc}"
            run.finished_at = utcnow()
    return get_run(run_id, engine=engine)


def get_run(run_id: int, *, engine: Engine | None = None) -> CheckRunOut:
    with session_scope(engine) as s:
        run = s.get(CheckRun, run_id)
        if run is None:
            raise LookupError(f"check run {run_id} not found")
        return run.to_schema()
