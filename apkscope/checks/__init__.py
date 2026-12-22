"""Feature 4: opt-in active checks against hosts the user confirmed."""

from __future__ import annotations

import httpx

from apkscope.checks.http import BudgetExceeded, GuardedClient, HostNotAllowed, parse_auth_header
from apkscope.checks.rules import CHECKS, CheckContext
from apkscope.schemas import CheckRunRequest, EndpointOut, FindingOut


class NotConfirmedError(PermissionError):
    pass


class NotVerifiedError(PermissionError):
    """The host has no proof of ownership yet. Carries the challenge to show the user."""

    def __init__(self, message: str, challenge):
        super().__init__(message)
        self.challenge = challenge


def run_checks(
    req: CheckRunRequest,
    endpoints_by_host: dict[str, list[EndpointOut]],
    *,
    confirmed_hosts: set[str],
    run_id: int | None = None,
    transport: httpx.BaseTransport | None = None,
) -> tuple[list[FindingOut], list[str], int]:
    """Run the requested checks. Returns (findings, log, requests_sent).

    Raises NotConfirmedError if any requested host is not confirmed: the caller should
    never get here in that case, but the check is repeated at the lowest level on purpose.
    """
    unconfirmed = set(endpoints_by_host) - confirmed_hosts
    if unconfirmed:
        raise NotConfirmedError(f"hosts not confirmed: {', '.join(sorted(unconfirmed))}")
    unknown = [c for c in req.checks if c not in CHECKS]
    if unknown:
        raise ValueError(f"unknown checks: {', '.join(unknown)}")

    auth = parse_auth_header(req.auth_header)
    findings: list[FindingOut] = []
    with GuardedClient(
        set(endpoints_by_host),
        max_requests=req.max_requests,
        delay_ms=req.delay_ms,
        timeout=req.timeout_seconds,
        verify_tls=req.verify_tls,
        auth_header=auth,
        transport=transport,
    ) as client:
        ctx = CheckContext(client=client, run_id=run_id, has_auth=auth is not None)
        for host, endpoints in endpoints_by_host.items():
            eps = endpoints[: req.max_endpoints_per_host]
            ctx.note(f"{host}: {len(eps)} endpoints")
            for name in [c for c in CHECKS if c in req.checks]:  # fixed, safe order
                try:
                    if name == "rate_limit":
                        new = CHECKS[name](ctx, host, eps, burst=req.burst_size)
                    else:
                        new = CHECKS[name](ctx, host, eps)
                except BudgetExceeded:
                    ctx.note(f"request budget ({req.max_requests}) reached during {name} on {host}; stopping")
                    return findings, ctx.log, client.sent
                except HostNotAllowed as exc:  # pragma: no cover - endpoints are per host
                    ctx.note(f"{name}: {exc}")
                    continue
                ctx.note(f"{host}: {name} -> {len(new)} finding(s)")
                findings.extend(new)
        return findings, ctx.log, client.sent
