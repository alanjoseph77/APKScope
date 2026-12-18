"""Active checks against an in-process fake API (httpx.MockTransport): no network."""

import json

import httpx
import pytest

from apkscope.checks import NotConfirmedError, run_checks
from apkscope.checks.http import GuardedClient, HostNotAllowed, BudgetExceeded, parse_auth_header
from apkscope.schemas import AuthStyle, CheckRunRequest, EndpointOut

HOST = "api.test.io"


def ep(path, method="GET", auth=AuthStyle.bearer, scheme="https", host=HOST):
    return EndpointOut(scheme=scheme, host=host, path=path, method=method, auth_style=auth)


class FakeApi:
    """Configurable fake server; records every request it receives."""

    def __init__(self, *, requires_auth=True, bola=False, rate_limit=False, verbose=False, cors="none", http_ok=False, hsts=True):
        self.requires_auth, self.bola, self.rate_limit, self.verbose = requires_auth, bola, rate_limit, verbose
        self.cors, self.http_ok, self.hsts = cors, http_ok, hsts
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        headers = {"content-type": "application/json"}
        if self.hsts and request.url.scheme == "https":
            headers["strict-transport-security"] = "max-age=31536000"
        if self.rate_limit:
            headers["x-ratelimit-limit"] = "100"
        origin = request.headers.get("origin")
        if origin and self.cors == "reflect":
            headers["access-control-allow-origin"] = origin
            headers["access-control-allow-credentials"] = "true"
        if request.url.scheme == "http":
            if self.http_ok:
                return httpx.Response(200, headers=headers, json={"ok": True})
            return httpx.Response(301, headers={"location": f"https://{request.url.host}{request.url.path}"})
        path = request.url.path
        if "apkscope-" in path or "%3C" in str(request.url) or "'" in request.url.query.decode():
            if self.verbose:
                return httpx.Response(500, text='Traceback (most recent call last):\n  File "app.py", line 3', headers={"content-type": "text/plain"})
            return httpx.Response(404, headers=headers, json={"error": "not found"})
        if self.requires_auth and "authorization" not in request.headers:
            return httpx.Response(401, headers=headers, json={"error": "unauthorized"})
        if path.startswith("/v1/users/"):
            uid = path.rsplit("/", 1)[-1]
            if not self.bola and uid != "1":
                return httpx.Response(403, headers=headers, json={"error": "forbidden"})
            return httpx.Response(200, headers=headers, json={"id": uid, "email": f"user{uid}@test.io"})
        return httpx.Response(200, headers=headers, json={"items": [1, 2, 3]})


def run(api, endpoints, **req):
    request = CheckRunRequest(host_ids=[1], delay_ms=0, burst_size=10, **req)
    findings, log, sent = run_checks(request, {HOST: endpoints}, confirmed_hosts={HOST}, transport=httpx.MockTransport(api))
    return {f.rule_id: f for f in findings}, log, sent


ENDPOINTS = [ep("/v1/users/{id}"), ep("/v1/feed"), ep("/v1/orders", method="POST")]


def test_secure_api_has_no_findings():
    api = FakeApi(rate_limit=True)
    found, log, sent = run(api, ENDPOINTS, auth_header="Authorization: Bearer test")
    assert found == {}
    assert sent == len(api.requests)


def test_only_safe_methods_are_ever_sent():
    api = FakeApi(bola=True, verbose=True, cors="reflect", http_ok=True, requires_auth=False)
    run(api, ENDPOINTS, auth_header="Authorization: Bearer test")
    assert {r.method for r in api.requests} <= {"GET", "HEAD", "OPTIONS"}
    assert all(r.url.host == HOST for r in api.requests)


def test_missing_auth():
    found, _, _ = run(FakeApi(requires_auth=False, rate_limit=True), ENDPOINTS)
    f = found["ACTIVE_MISSING_AUTH"]
    assert f.owasp == "API2:2023" and f.severity.value == "high"
    assert f.evidence["unauthenticated"]["status"] == 200


def test_bola_needs_auth_and_flags_adjacent_ids():
    found, log, _ = run(FakeApi(bola=True, rate_limit=True), ENDPOINTS)
    assert "ACTIVE_POSSIBLE_BOLA" not in found
    assert any("BOLA check skipped" in line for line in log)
    found, _, _ = run(FakeApi(bola=True, rate_limit=True), ENDPOINTS, auth_header="Authorization: Bearer t")
    assert found["ACTIVE_POSSIBLE_BOLA"].owasp == "API1:2023"


def test_no_rate_limit():
    found, _, _ = run(FakeApi(), ENDPOINTS, auth_header="Authorization: Bearer t")
    assert found["ACTIVE_NO_RATE_LIMIT"].owasp == "API4:2023"
    assert found["ACTIVE_NO_RATE_LIMIT"].evidence["requests"] == 10


def test_verbose_errors():
    found, _, _ = run(FakeApi(verbose=True, rate_limit=True), ENDPOINTS, checks=["verbose_errors"])
    f = found["ACTIVE_VERBOSE_ERRORS"]
    assert f.evidence["signature"] == "Python traceback" and f.owasp == "API8:2023"


def test_cors_reflection_with_credentials():
    found, _, _ = run(FakeApi(cors="reflect"), ENDPOINTS, checks=["cors"], auth_header="Authorization: Bearer t")
    f = found["ACTIVE_CORS_MISCONFIG"]
    assert f.severity.value == "high"


def test_transport_http_and_hsts():
    found, _, _ = run(FakeApi(http_ok=True, hsts=False), ENDPOINTS, checks=["transport"])
    assert found["ACTIVE_HTTP_SERVED"].severity.value == "high"
    assert "ACTIVE_NO_HSTS" in found
    found, _, _ = run(FakeApi(), ENDPOINTS, checks=["transport"])
    assert found == {}  # redirects to HTTPS and sends HSTS


def test_budget_stops_the_run():
    api = FakeApi()
    _, log, sent = run(api, ENDPOINTS, max_requests=3, auth_header="Authorization: Bearer t")
    assert sent == 3 == len(api.requests)
    assert any("budget" in line for line in log)


def test_unconfirmed_hosts_refused():
    with pytest.raises(NotConfirmedError):
        run_checks(CheckRunRequest(host_ids=[1]), {HOST: ENDPOINTS}, confirmed_hosts=set())


def test_guarded_client_rules():
    with GuardedClient({HOST}, max_requests=1, transport=httpx.MockTransport(FakeApi())) as c:
        with pytest.raises(ValueError):
            c.request("POST", f"https://{HOST}/x")
        with pytest.raises(ValueError):
            c.request("DELETE", f"https://{HOST}/x")
        with pytest.raises(HostNotAllowed):
            c.request("GET", "https://evil.example/x")
        c.request("GET", f"https://{HOST}/x")
        with pytest.raises(BudgetExceeded):
            c.request("GET", f"https://{HOST}/x")


def test_auth_header_parsing():
    assert parse_auth_header("Authorization: Bearer abc") == ("Authorization", "Bearer abc")
    assert parse_auth_header(None) is None
    with pytest.raises(ValueError):
        parse_auth_header("Bearer abc")
