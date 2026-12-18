"""The active checks. Each takes a CheckContext and the endpoints of one confirmed host and
returns findings. They only read (GET/HEAD/OPTIONS) and stay inside the run's budget.

Results are leads, not verdicts: an endpoint that answers without credentials may be
public on purpose, and two different objects for adjacent IDs only suggest BOLA until a
person confirms the second object belongs to someone else. Descriptions say so.
"""

from __future__ import annotations

import json
import re
import secrets as pyrandom
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field

from apkscope.checks.http import Exchange, GuardedClient
from apkscope.owasp import API_TOP10_2023
from apkscope.schemas import AuthStyle, EndpointOut, FindingOut, FindingSource, Severity

READ_METHODS = {"GET", "UNKNOWN"}
ID_PARAM = re.compile(r"\{([^}]*(?:id|Id|ID|uuid|Uuid|no|No|num|number|key)[^}]*)\}")
ANY_PARAM = re.compile(r"\{[^}]*\}")
NUMERIC_SEGMENT = re.compile(r"/(\d{1,12})(?=/|$)")
CORS_TEST_ORIGIN = "https://apkscope-cors-probe.invalid"

ERROR_SIGNATURES = [
    (re.compile(r"Traceback \(most recent call last\)"), "Python traceback"),
    (re.compile(r"\bat [\w$.]+\([\w$]+\.(?:java|kt):\d+\)"), "Java/Kotlin stack trace"),
    (re.compile(r"\bat [\w.<>]+\(.*\.cs:line \d+\)"), ".NET stack trace"),
    (re.compile(r"(?:Error|TypeError|ReferenceError): .*\n\s+at .+\(.+:\d+:\d+\)"), "Node.js stack trace"),
    (re.compile(r"Whitelabel Error Page"), "Spring Boot default error page"),
    (re.compile(r"You're seeing this error because you have <code>DEBUG = True"), "Django debug page"),
    (re.compile(r"(?i)SQL syntax.*MySQL|PG::SyntaxError|ORA-\d{5}|SQLSTATE\[|sqlite3\.OperationalError|SQLException"), "Database error"),
    (re.compile(r"(?i)<b>(?:Fatal error|Warning|Notice)</b>:.* on line <b>\d+"), "PHP error"),
    (re.compile(r"\"(?:stack|stackTrace|trace|exception)\"\s*:\s*[\[\"]"), "Stack trace in JSON error"),
    (re.compile(r"(?i)laravel|symfony\\component|ActiveRecord::|Werkzeug Debugger"), "Framework debug output"),
]
RATE_LIMIT_HEADERS = ("ratelimit-limit", "ratelimit-remaining", "x-ratelimit-limit", "x-ratelimit-remaining", "x-rate-limit-limit", "retry-after")


@dataclass
class CheckContext:
    client: GuardedClient
    run_id: int | None = None
    has_auth: bool = False
    log: list[str] = field(default_factory=list)

    def note(self, msg: str) -> None:
        self.log.append(msg)


def concrete_url(ep: EndpointOut, value: str = "1") -> str:
    path = ANY_PARAM.sub(value, ep.path)
    return f"{ep.scheme}://{ep.host}{path}"


def _finding(ctx: CheckContext, rule: str, severity: Severity, title: str, description: str, owasp: str,
             endpoint: str | None, recommendation: str, evidence: dict) -> FindingOut:
    return FindingOut(
        source=FindingSource.active,
        rule_id=rule,
        severity=severity,
        title=title,
        description=description,
        owasp=owasp,
        owasp_name=API_TOP10_2023[owasp],
        location=endpoint,
        endpoint=endpoint,
        evidence=evidence,
        recommendation=recommendation,
        check_run_id=ctx.run_id,
    )


def _readable(endpoints: list[EndpointOut]) -> list[EndpointOut]:
    return [e for e in endpoints if e.method in READ_METHODS and e.scheme in ("http", "https")]


def _looks_like_login_page(ex: Exchange) -> bool:
    ctype = ex.headers.get("content-type", "")
    return "html" in ctype and re.search(r"(?i)<input[^>]+type=[\"']?password|sign in|log in", ex.body) is not None


# --- API2: missing authentication -----------------------------------------------------


def check_missing_auth(ctx: CheckContext, host: str, endpoints: list[EndpointOut]) -> list[FindingOut]:
    out = []
    protected = [e for e in _readable(endpoints) if e.auth_style != AuthStyle.none]
    for ep in protected:
        url = concrete_url(ep)
        ex = ctx.client.request("GET", url, authenticated=False)
        if ex.ok and ex.body.strip() and not _looks_like_login_page(ex):
            out.append(_finding(
                ctx, "ACTIVE_MISSING_AUTH", Severity.high,
                "Endpoint answered without credentials",
                f"The app sends {ep.auth_style.value} credentials to {ep.method} {ep.path}, but the server "
                f"returned {ex.status} with a body when the request carried no credentials. Check whether "
                "the response contains data that should require authentication.",
                "API2:2023", url,
                "Require and validate credentials on every non-public endpoint, in a shared middleware "
                "rather than per handler. Return 401 when they are missing or invalid.",
                {"unauthenticated": ex.evidence(), "app_auth": ep.auth_evidence},
            ))
    return out


# --- API1: broken object level authorization ------------------------------------------


def _id_variants(ep: EndpointOut) -> tuple[str, str] | None:
    m = ID_PARAM.search(ep.path)
    if m:
        path_a = ID_PARAM.sub("1", ep.path, count=1)
        path_b = ID_PARAM.sub("2", ep.path, count=1)
    else:
        n = NUMERIC_SEGMENT.search(ep.path)
        if not n:
            return None
        value = int(n.group(1))
        path_a = ep.path
        path_b = ep.path[: n.start(1)] + str(value + 1) + ep.path[n.end(1):]
    path_a, path_b = ANY_PARAM.sub("1", path_a), ANY_PARAM.sub("1", path_b)
    base = f"{ep.scheme}://{ep.host}"
    return base + path_a, base + path_b


def _json(body: str):
    try:
        return json.loads(body)
    except ValueError:
        return None


def check_bola(ctx: CheckContext, host: str, endpoints: list[EndpointOut]) -> list[FindingOut]:
    if not ctx.has_auth:
        ctx.note(f"{host}: BOLA check skipped (needs an auth header for a test account)")
        return []
    out = []
    for ep in _readable(endpoints):
        variants = _id_variants(ep)
        if not variants:
            continue
        a = ctx.client.request("GET", variants[0])
        if not a.ok:
            continue
        b = ctx.client.request("GET", variants[1])
        ja, jb = _json(a.body), _json(b.body)
        if b.ok and ja is not None and jb is not None and ja != jb and len(b.body) > 20:
            out.append(_finding(
                ctx, "ACTIVE_POSSIBLE_BOLA", Severity.medium,
                "Possible broken object level authorization",
                "With the same credentials, adjacent object IDs both returned 2xx and different JSON "
                "objects. If the test account should only see one of them, this is BOLA. Confirm by "
                "checking who owns the second object.",
                "API1:2023", ep.url,
                "Authorize every object access against the caller (owner or role check on the server), "
                "and prefer random, non-sequential IDs.",
                {"first": a.evidence(), "second": b.evidence()},
            ))
    return out


# --- API4: rate limiting -----------------------------------------------------------------


def check_rate_limit(ctx: CheckContext, host: str, endpoints: list[EndpointOut], burst: int = 30) -> list[FindingOut]:
    candidates = _readable(endpoints)
    if not candidates:
        return []
    ep = sorted(candidates, key=lambda e: ("{" in e.path, e.auth_style == AuthStyle.none))[0]
    url = concrete_url(ep)
    n = min(burst, ctx.client.remaining)
    if n < 5:
        ctx.note(f"{host}: rate-limit check skipped (budget left: {ctx.client.remaining})")
        return []
    statuses: Counter = Counter()
    headers_seen: set[str] = set()
    for _ in range(n):
        ex = ctx.client.request("GET", url, no_delay=True)
        statuses[ex.status or "error"] += 1
        headers_seen |= {h for h in ex.headers if h in RATE_LIMIT_HEADERS}
        if ex.status == 429:
            break
    if statuses.get(429) or headers_seen:
        ctx.note(f"{host}: rate limiting present ({dict(statuses)}, headers {sorted(headers_seen)})")
        return []
    if statuses.get("error", 0) == sum(statuses.values()):
        return []
    return [_finding(
        ctx, "ACTIVE_NO_RATE_LIMIT", Severity.medium,
        "No rate limiting observed",
        f"{n} rapid requests to {url} got no 429 response and no rate-limit headers. Without limits, "
        "clients can brute-force credentials and IDs or exhaust server resources.",
        "API4:2023", url,
        "Apply per-client and per-user rate limits (e.g. at the API gateway), return 429 with "
        "Retry-After, and expose RateLimit-* headers.",
        {"requests": n, "status_counts": {str(k): v for k, v in statuses.items()}},
    )]


# --- API8: verbose errors ----------------------------------------------------------------


def _error_signature(body: str) -> str | None:
    for pattern, name in ERROR_SIGNATURES:
        if pattern.search(body):
            return name
    return None


def check_verbose_errors(ctx: CheckContext, host: str, endpoints: list[EndpointOut]) -> list[FindingOut]:
    readable = _readable(endpoints)
    scheme = readable[0].scheme if readable else (endpoints[0].scheme if endpoints else "https")
    probes = [f"{scheme}://{host}/apkscope-{pyrandom.token_hex(4)}"]
    for ep in [e for e in readable if "{" in e.path][:3]:
        probes.append(concrete_url(ep, "%27%22%3Capkscope%3E"))
    for ep in [e for e in readable if "{" not in e.path][:2]:
        probes.append(concrete_url(ep) + "?id=%27&page=-1&limit=abc")
    for url in probes:
        ex = ctx.client.request("GET", url)
        sig = _error_signature(ex.body) if ex.body else None
        if sig:
            return [_finding(
                ctx, "ACTIVE_VERBOSE_ERRORS", Severity.medium,
                "Verbose error messages",
                f"A malformed request returned a {sig.lower()}, which leaks internal paths, frameworks "
                "or queries that help an attacker.",
                "API8:2023", url,
                "Return generic error bodies in production (status + short message + correlation ID) "
                "and log details server-side only. Turn off framework debug modes.",
                {"signature": sig, "response": ex.evidence()},
            )]
    return []


# --- API8: CORS --------------------------------------------------------------------------


def check_cors(ctx: CheckContext, host: str, endpoints: list[EndpointOut]) -> list[FindingOut]:
    readable = _readable(endpoints)
    if readable:
        ep = readable[0]
        ex = ctx.client.request("GET", concrete_url(ep), headers={"Origin": CORS_TEST_ORIGIN})
    elif endpoints:
        ep = endpoints[0]
        ex = ctx.client.request("OPTIONS", concrete_url(ep), headers={
            "Origin": CORS_TEST_ORIGIN, "Access-Control-Request-Method": ep.method if ep.method != "UNKNOWN" else "GET"})
    else:
        return []
    acao = ex.headers.get("access-control-allow-origin")
    creds = ex.headers.get("access-control-allow-credentials", "").lower() == "true"
    if not acao:
        return []
    if acao in (CORS_TEST_ORIGIN, "null"):
        severity = Severity.high if creds else Severity.medium
        detail = "reflects an arbitrary Origin" if acao != "null" else "allows the 'null' origin"
        return [_finding(
            ctx, "ACTIVE_CORS_MISCONFIG", severity,
            "CORS policy trusts any origin" + (" with credentials" if creds else ""),
            f"The server {detail}" + (" and allows credentials, so any website a user visits can make "
            "authenticated requests and read the responses." if creds else ", so any website can read "
            "responses that do not need cookies."),
            "API8:2023", ex.url,
            "Allow-list exact trusted origins; never reflect the Origin header, never allow 'null', and "
            "only send Access-Control-Allow-Credentials for allow-listed origins.",
            {"response": ex.evidence(), "origin_sent": CORS_TEST_ORIGIN},
        )]
    if acao == "*" and creds:
        return [_finding(
            ctx, "ACTIVE_CORS_WILDCARD_CREDENTIALS", Severity.low,
            "CORS wildcard combined with credentials",
            "Access-Control-Allow-Origin is '*' while Access-Control-Allow-Credentials is true. Browsers "
            "block this combination, but it shows the policy was not designed deliberately.",
            "API8:2023", ex.url,
            "Use an explicit origin allow-list.",
            {"response": ex.evidence()},
        )]
    return []


# --- API8: transport security ---------------------------------------------------------


def check_transport(ctx: CheckContext, host: str, endpoints: list[EndpointOut]) -> list[FindingOut]:
    out: list[FindingOut] = []
    readable = _readable(endpoints) or endpoints
    if not readable:
        return out
    ep = readable[0]
    path = ANY_PARAM.sub("1", ep.path)
    bare_host = host.split(":", 1)[0]

    plain = ctx.client.request("GET", f"http://{bare_host}{path}", authenticated=False)
    if plain.status is not None:
        location = plain.headers.get("location", "")
        redirects_to_https = 300 <= plain.status < 400 and location.startswith("https://")
        if not redirects_to_https:
            out.append(_finding(
                ctx, "ACTIVE_HTTP_SERVED", Severity.high,
                "API served over plain HTTP",
                f"http://{bare_host}{path} answered {plain.status} without redirecting to HTTPS, so "
                "requests and tokens can be read or changed on the network.",
                "API8:2023", plain.url,
                "Serve the API over HTTPS only: redirect or refuse HTTP, enable HSTS, and set "
                "cleartextTrafficPermitted=\"false\" in the app.",
                {"response": plain.evidence()},
            ))
    if ep.scheme == "https" or any(e.scheme == "https" for e in endpoints):
        secure = ctx.client.request("GET", f"https://{host}{path}", authenticated=False)
        if secure.status is not None and "strict-transport-security" not in secure.headers:
            out.append(_finding(
                ctx, "ACTIVE_NO_HSTS", Severity.low,
                "HSTS header missing",
                "HTTPS responses carry no Strict-Transport-Security header. Mobile clients are less "
                "affected than browsers, but any web client of this API can be downgraded.",
                "API8:2023", secure.url,
                "Send Strict-Transport-Security: max-age=31536000; includeSubDomains.",
                {"response": secure.evidence()},
            ))
    return out


CHECKS: dict[str, Callable[..., list[FindingOut]]] = {
    "transport": check_transport,
    "missing_auth": check_missing_auth,
    "bola": check_bola,
    "cors": check_cors,
    "verbose_errors": check_verbose_errors,
    "rate_limit": check_rate_limit,
}
