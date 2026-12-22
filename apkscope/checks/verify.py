"""Proof of host ownership before active checks.

Ticking "I am authorised" is easy to do for someone else's API. Before APKScope sends a
single live request to a public host, the user has to show control of it, the same way
search consoles and certificate authorities do:

- DNS: a TXT record ``apkscope-verify=<token>`` on ``_apkscope.<host>`` (or on the host
  itself, or on a parent domain, which covers every subdomain), or
- HTTP: ``https://<host>/.well-known/apkscope-verify.txt`` containing the token.

The token is an HMAC of the host name with a random key kept in the data directory, so it
is stable for one installation and useless on another. Loopback and private-network
addresses (a lab server, the Android emulator's 10.0.2.2) need no proof.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import logging
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

import httpx

from apkscope.config import get_settings
from apkscope.hosts import bare

log = logging.getLogger("apkscope.checks")

TXT_PREFIX = "apkscope-verify="
WELL_KNOWN_PATH = "/.well-known/apkscope-verify.txt"
VERIFICATION_VALID_FOR = timedelta(days=30)

TxtLookup = Callable[[str], list[str]]
HttpGet = Callable[[str], tuple[int, str]]


@dataclass(frozen=True)
class Challenge:
    host: str
    token: str
    dns_names: list[str]
    dns_value: str
    file_url: str
    file_content: str


@dataclass(frozen=True)
class VerificationResult:
    ok: bool
    method: str | None  # dns | http | private-network
    detail: str


def _key_path() -> Path:
    return get_settings().data_dir / "verification.key"


def _key() -> bytes:
    path = _key_path()
    if path.is_file():
        return bytes.fromhex(path.read_text().strip())
    path.parent.mkdir(parents=True, exist_ok=True)
    key = secrets.token_bytes(32)
    path.write_text(key.hex())
    try:
        path.chmod(0o600)
    except OSError:  # pragma: no cover - Windows
        pass
    return key


def token_for(host: str) -> str:
    return hmac.new(_key(), bare(host).encode(), hashlib.sha256).hexdigest()[:32]


def is_exempt(host: str) -> bool:
    """Loopback, private and link-local addresses: the user's own machine or network."""
    host = bare(host).strip("[]")
    if host == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local


def _parents(host: str) -> list[str]:
    """api.dev.example.com -> [api.dev.example.com, dev.example.com, example.com]."""
    labels = host.split(".")
    return [".".join(labels[i:]) for i in range(len(labels) - 1)]


def challenge(host: str) -> Challenge:
    host = bare(host)
    token = token_for(host)
    names = [f"_apkscope.{host}", host] + [f"_apkscope.{p}" for p in _parents(host)[1:]]
    return Challenge(
        host=host,
        token=token,
        dns_names=names,
        dns_value=TXT_PREFIX + token,
        file_url=f"https://{host}{WELL_KNOWN_PATH}",
        file_content=token,
    )


def default_txt_lookup(name: str) -> list[str]:
    import dns.exception
    import dns.resolver

    try:
        answer = dns.resolver.resolve(name, "TXT", lifetime=5)
    except (dns.exception.DNSException, OSError):
        return []
    return [b"".join(r.strings).decode(errors="replace") for r in answer]


def default_http_get(url: str) -> tuple[int, str]:
    try:
        # Redirects are not followed: the file has to be served by the host itself.
        with httpx.Client(timeout=8, follow_redirects=False, headers={"User-Agent": "apkscope-verify"}) as client:
            r = client.get(url)
            return r.status_code, r.text[:4096]
    except httpx.HTTPError as exc:
        return 0, str(exc)


def verify(
    host: str,
    *,
    txt_lookup: TxtLookup | None = None,
    http_get: HttpGet | None = None,
) -> VerificationResult:
    host = bare(host)
    if is_exempt(host):
        return VerificationResult(True, "private-network", f"{host} is a private or loopback address")
    c = challenge(host)
    txt_lookup = txt_lookup or default_txt_lookup
    http_get = http_get or default_http_get

    # A parent domain's record proves control of every name under it.
    for name in [f"_apkscope.{p}" for p in _parents(host)] + [host]:
        if any(rec.strip().strip('"') == c.dns_value for rec in txt_lookup(name)):
            log.info("verified %s by DNS TXT on %s", host, name)
            return VerificationResult(True, "dns", f"TXT record found on {name}")

    status, body = http_get(c.file_url)
    if status == 200 and c.token in body:
        log.info("verified %s by %s", host, c.file_url)
        return VerificationResult(True, "http", f"token found at {c.file_url}")

    http_note = f"HTTP {status}" if status else body or "no response"
    return VerificationResult(
        False,
        None,
        f"No proof of ownership found for {host}. Add a DNS TXT record {c.dns_value!r} on "
        f"{c.dns_names[0]}, or serve the token at {c.file_url} ({http_note}).",
    )
