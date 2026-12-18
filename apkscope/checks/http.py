"""A guarded HTTP client for active checks.

Guard rails, enforced here rather than in each check:
- only hosts in the allow-list (the hosts the user confirmed) can be contacted;
- only GET, HEAD and OPTIONS are ever sent, so checks cannot create, change or delete data;
- a hard request budget for the whole run, and a delay between requests;
- redirects are not followed automatically (a redirect to another host is not followed at all).
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import httpx

from apkscope import __version__

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
USER_AGENT = f"APKScope/{__version__} (authorised API security test)"
BODY_EXCERPT = 300


class BudgetExceeded(Exception):
    pass


class HostNotAllowed(Exception):
    pass


@dataclass
class Exchange:
    """What a check needs from one request/response, small enough to keep as evidence."""

    method: str
    url: str
    status: int | None
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""
    error: str | None = None
    elapsed_ms: int = 0

    @property
    def ok(self) -> bool:
        return self.status is not None and 200 <= self.status < 300

    def evidence(self) -> dict:
        keep = {
            k: v
            for k, v in self.headers.items()
            if k.lower().startswith(("access-control-", "content-type", "location", "ratelimit", "x-ratelimit", "retry-after", "strict-transport", "server", "www-authenticate"))
        }
        return {
            "request": f"{self.method} {self.url}",
            "status": self.status,
            "headers": keep,
            "body_excerpt": self.body[:BODY_EXCERPT],
            "error": self.error,
        }


class GuardedClient:
    def __init__(
        self,
        allowed_hosts: set[str],
        *,
        max_requests: int,
        delay_ms: int = 0,
        timeout: float = 10,
        verify_tls: bool = True,
        auth_header: tuple[str, str] | None = None,
        transport: httpx.BaseTransport | None = None,
    ):
        self.allowed_hosts = {h.lower() for h in allowed_hosts}
        self.max_requests = max_requests
        self.delay = delay_ms / 1000
        self.auth_header = auth_header
        self.sent = 0
        self._client = httpx.Client(
            timeout=timeout,
            verify=verify_tls,
            follow_redirects=False,
            headers={"User-Agent": USER_AGENT},
            transport=transport,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> GuardedClient:
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    @property
    def remaining(self) -> int:
        return self.max_requests - self.sent

    def request(
        self,
        method: str,
        url: str,
        *,
        authenticated: bool = True,
        headers: dict[str, str] | None = None,
        no_delay: bool = False,
    ) -> Exchange:
        method = method.upper()
        if method not in SAFE_METHODS:
            raise ValueError(f"{method} is not allowed: active checks only send GET, HEAD and OPTIONS")
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        if parts.port and parts.port not in (80, 443):
            host = f"{host}:{parts.port}"
        if host not in self.allowed_hosts and (parts.hostname or "").lower() not in self.allowed_hosts:
            raise HostNotAllowed(f"{host} is not a confirmed host")
        if self.sent >= self.max_requests:
            raise BudgetExceeded(f"request budget of {self.max_requests} used up")

        if self.sent and self.delay and not no_delay:
            time.sleep(self.delay)
        self.sent += 1
        h = dict(headers or {})
        if authenticated and self.auth_header:
            h.setdefault(self.auth_header[0], self.auth_header[1])
        started = time.monotonic()
        try:
            resp = self._client.request(method, url, headers=h)
            body = resp.text if method != "HEAD" else ""
            return Exchange(
                method=method,
                url=url,
                status=resp.status_code,
                headers={k.lower(): v for k, v in resp.headers.items()},
                body=body[:20000],
                elapsed_ms=int((time.monotonic() - started) * 1000),
            )
        except httpx.HTTPError as exc:
            return Exchange(method=method, url=url, status=None, error=f"{type(exc).__name__}: {exc}",
                            elapsed_ms=int((time.monotonic() - started) * 1000))


def parse_auth_header(raw: str | None) -> tuple[str, str] | None:
    if not raw:
        return None
    name, sep, value = raw.partition(":")
    if not sep or not name.strip() or not value.strip():
        raise ValueError("auth header must look like 'Name: value'")
    return name.strip(), value.strip()
