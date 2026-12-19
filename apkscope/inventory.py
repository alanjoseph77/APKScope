"""Feature 3: turn raw call sites into a de-duplicated endpoint inventory.

For each endpoint: scheme, host, path, method, query parameters, a guessed auth style
(Bearer, API key, Basic or none) with the evidence for that guess, and every file:line
where it was found.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from urllib.parse import urlsplit

from apkscope.hosts import is_non_production, is_third_party, is_valid_host
from apkscope.schemas import (
    ApiCall,
    AuthStyle,
    BaseUrl,
    EndpointOut,
    ExtractionResult,
    HostOut,
    SourceLocation,
)

MAX_OCCURRENCES = 25

API_PATH = re.compile(r"(^|/)(api|rest|graphql|gql|v\d+(\.\d+)?|rpc|services?)(/|$)|\.json$", re.IGNORECASE)
_PLACEHOLDER_PREFIX = re.compile(r"^\{[^}/]*\}")


# --- URL joining -----------------------------------------------------------------------


def join_url(base: str, target: str, style: str) -> str:
    """Retrofit resolves like a browser (a leading '/' replaces the base path); axios and
    most hand-written code simply concatenate."""
    if style == "retrofit":
        if target.startswith("/"):
            parts = urlsplit(base)
            return f"{parts.scheme}://{parts.netloc}{target}"
        return (base if base.endswith("/") else base + "/") + target
    return base.rstrip("/") + "/" + target.lstrip("/")


class BasePicker:
    """Chooses the base URL for relative calls. Pools and fallbacks are computed once:
    doing this per call was O(calls x base URLs), which took minutes on large apps."""

    def __init__(self, bases: list[BaseUrl]):
        bases = usable_bases(bases)
        # Verified app-link hosts from the manifest are a last resort: they say which domain
        # the app owns, not that its API lives there.
        fallback_only = [b for b in bases if b.kind == "deep-link"]
        bases = [b for b in bases if b.kind != "deep-link"] or fallback_only
        self.only_fallback = bool(bases) and bases is fallback_only
        self.empty = not bases
        self._pools: dict[bool, tuple[dict[str, str], str | None, bool]] = {}
        for is_js in (False, True):
            preferred = [b for b in bases if b.kind in (("js-baseurl", "config") if is_js else ("retrofit-baseurl",))]
            pool = preferred or [b for b in bases if b.kind.startswith("js") == is_js] or bases
            by_file: dict[str, str] = {}
            for b in pool:
                by_file.setdefault(b.location.file, b.url)
            counts = Counter(b.url for b in pool)
            fallback = counts.most_common(1)[0][0] if counts else None
            self._pools[is_js] = (by_file, fallback, len(counts) > 1)

    def pick(self, call: ApiCall) -> tuple[str | None, bool]:
        """(base, inferred) for a relative call."""
        if self.empty:
            return None, True
        by_file, fallback, ambiguous = self._pools[call.kind.startswith("js")]
        if call.location.file in by_file and not self.only_fallback:
            return by_file[call.location.file], False
        return fallback, ambiguous or self.only_fallback


def base_host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def usable_bases(bases: list[BaseUrl]) -> list[BaseUrl]:
    """Base URLs that can be the app's backend: a real hostname that is not a docs or
    library host. Hermes string tables are full of junk like "https://e" or "http://*"."""
    out = []
    for b in bases:
        host = base_host(b.url)
        if is_valid_host(host) and not is_third_party(host):
            out.append(b)
    return out


def _pick_base(call: ApiCall, bases: list[BaseUrl]) -> tuple[str | None, bool]:
    return BasePicker(bases).pick(call)


def _normalise_path(path: str) -> str:
    path = re.sub(r"/{2,}", "/", path or "/")
    if not path.startswith("/"):
        path = "/" + path
    if len(path) > 1:
        path = path.rstrip("/")
    return path


def resolve_call(
    call: ApiCall, bases: list[BaseUrl] | BasePicker
) -> tuple[str, str, str, list[str], bool] | None:
    """(scheme, host, path, query_params, base_inferred) for a call, or None."""
    picker = bases if isinstance(bases, BasePicker) else BasePicker(bases)
    target = call.target.strip()
    inferred = False
    if "://" not in target:
        # "{baseUrl}/v1/x" where the variable could not be resolved: treat as relative.
        target = _PLACEHOLDER_PREFIX.sub("", target)
        if target == "{@Url}":
            target = "/{dynamic}"
        base, inferred = picker.pick(call)
        if base is None:
            return "https", "unknown-host", _normalise_path(target.split("?", 1)[0]), list(call.query_params), True
        target = join_url(base, target, "retrofit" if call.kind == "retrofit" else "concat")
    try:
        parts = urlsplit(target)
    except ValueError:
        return None
    host = (parts.hostname or "").lower()
    if not host or "{" in host or not is_valid_host(host):
        return None
    if parts.port and parts.port not in (80, 443):
        host = f"{host}:{parts.port}"
    query = [q.split("=", 1)[0] for q in parts.query.split("&") if q] + list(call.query_params)
    return parts.scheme.lower(), host, _normalise_path(parts.path), list(dict.fromkeys(query)), inferred


# --- auth guessing ---------------------------------------------------------------------

_STRENGTH = {AuthStyle.bearer: 3, AuthStyle.basic: 2, AuthStyle.api_key: 1, AuthStyle.none: 0}


def guess_auth(hints: list[str]) -> tuple[AuthStyle, str | None]:
    h = [x.lower() for x in hints]
    if "bearer" in h:
        return AuthStyle.bearer, ", ".join(hints)
    if "basic" in h:
        return AuthStyle.basic, ", ".join(hints)
    if "header:authorization" in h:
        # An Authorization header with an unknown scheme is nearly always a bearer token.
        return AuthStyle.bearer, ", ".join(hints)
    if any(x.startswith("header:") or x.startswith("query:") for x in h if x != "header:cookie"):
        return AuthStyle.api_key, ", ".join(hints)
    return AuthStyle.none, None


# --- build -----------------------------------------------------------------------------


def build_inventory(
    ex: ExtractionResult, app_link_hosts: list[str] | tuple[str, ...] = ()
) -> tuple[list[EndpointOut], list[HostOut]]:
    """``app_link_hosts``: verified deep-link hosts from the manifest, used as the base
    for relative paths only when the code names no backend URL at all."""
    base_set = {b.url.rstrip("/") for b in ex.base_urls}
    loc = SourceLocation(file="AndroidManifest.xml", line=0, snippet=None)
    link_bases = [BaseUrl(url=f"https://{h}", kind="deep-link", location=loc) for h in app_link_hosts]
    picker = BasePicker(ex.base_urls + link_bases)
    merged: dict[tuple[str, str, str, str], EndpointOut] = {}
    api_hosts: set[str] = set()

    for call in ex.calls:
        if call.kind == "url-literal" and call.target.rstrip("/") in base_set:
            continue  # the base URL itself is not an endpoint
        resolved = resolve_call(call, picker)
        if resolved is None:
            continue
        scheme, host, path, query, inferred = resolved
        method = (call.method or "UNKNOWN").upper()
        if call.kind != "url-literal" and not is_third_party(host):
            api_hosts.add(host)
        hints = list(call.auth_hints)
        evidence_prefix = ""
        if not hints and call.kind != "url-literal" and ex.global_auth_hints:
            hints = list(ex.global_auth_hints)
            evidence_prefix = "interceptor: "
        style, evidence = guess_auth(hints)
        key = (scheme, host, path, method)
        ep = merged.get(key)
        if ep is None:
            ep = merged[key] = EndpointOut(
                scheme=scheme,
                host=host,
                path=path,
                method=method,
                query_params=query,
                auth_style=style,
                auth_evidence=(evidence_prefix + evidence) if evidence else None,
                sources=[call.kind],
                base_url_inferred=inferred,
            )
        else:
            if call.kind not in ep.sources:
                ep.sources.append(call.kind)
            ep.query_params = list(dict.fromkeys(ep.query_params + query))
            ep.base_url_inferred = ep.base_url_inferred and inferred
            if _STRENGTH[style] > _STRENGTH[ep.auth_style]:
                ep.auth_style, ep.auth_evidence = style, (evidence_prefix + evidence) if evidence else None
        if len(ep.occurrences) < MAX_OCCURRENCES and call.location not in ep.occurrences:
            ep.occurrences.append(call.location)

    # A bare URL literal adds nothing when the same URL is already known with a method.
    # Nor does a literal that is only the leading fragment of a concatenated URL
    # ("https://h/api/items/" + id + "/like").
    known = {(s, h, p) for (s, h, p, m) in merged if m != "UNKNOWN"}
    prefixes: dict[str, set[str]] = defaultdict(set)  # every parent path of a known path
    for _s, h, p in known:
        parts = p.split("/")
        for i in range(1, len(parts)):
            prefixes[h].add("/".join(parts[:i]) or "/")

    def redundant(s: str, h: str, p: str) -> bool:
        return (s, h, p) in known or (p.rstrip("/") or "/") in prefixes[h]

    endpoints = [ep for (s, h, p, m), ep in merged.items() if m != "UNKNOWN" or not redundant(s, h, p)]

    for ep in endpoints:
        ep.likely_api = not is_third_party(ep.host) and (
            ep.method != "UNKNOWN"
            or ep.host in api_hosts
            or bool(API_PATH.search(ep.path))
            or ep.scheme in ("ws", "wss")
        )

    endpoints.sort(key=lambda e: (not e.likely_api, e.host, e.path, e.method))
    return endpoints, build_hosts(endpoints, ex.base_urls)


def build_hosts(endpoints: list[EndpointOut], bases: list[BaseUrl]) -> list[HostOut]:
    schemes: dict[str, set[str]] = defaultdict(set)
    counts: Counter[str] = Counter()
    for ep in endpoints:
        schemes[ep.host].add(ep.scheme)
        counts[ep.host] += 1
    for b in bases:
        host = base_host(b.url)
        if is_valid_host(host):
            schemes[host].add(urlsplit(b.url).scheme.lower())
    hosts = [
        HostOut(
            host=h,
            schemes=sorted(s),
            endpoint_count=counts[h],
            non_production=is_non_production(h),
            third_party=is_third_party(h),
        )
        for h, s in schemes.items()
        if h != "unknown-host" or counts[h]
    ]
    # The app's own hosts first, then docs and library hosts.
    hosts.sort(key=lambda x: (x.third_party, -x.endpoint_count, x.host))
    return hosts
