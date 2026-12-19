"""Find HTTP call sites in decompiled Java and in JavaScript bundles.

Supported:
- Retrofit interface methods (@GET/@POST/... and @HTTP), plus @Header/@Headers/@Query
- OkHttp Request.Builder().url(...) chains, with .post()/.put()/.method() etc.
- Volley Request subclasses (new StringRequest(Request.Method.POST, url, ...))
- JS fetch(), axios.<verb>(), axios.create({baseURL}) instances, {url, method} configs
- any other http(s):// or ws(s):// literal, as a fallback

Everything is pattern-based on jadx output (which is run with --no-imports, so annotations
appear fully qualified, e.g. @retrofit2.http.GET). That is good enough for inventory; it
is not a Java parser.
"""

from __future__ import annotations

import re

from apkscope.extraction.sources import SourceText
from apkscope.extraction.textutil import LineIndex, call_args, matching_paren, resolve_concat
from apkscope.schemas import ApiCall, BaseUrl, SourceLocation

HTTP_METHODS = ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")
VOLLEY_METHODS = {0: "GET", 1: "POST", 2: "PUT", 3: "DELETE", 4: "HEAD", 5: "OPTIONS", 6: "TRACE", 7: "PATCH"}

AUTH_HEADER_NAMES = re.compile(
    r"^(authorization|x-api-key|api-key|apikey|x-auth-token|x-access-token|x-client-secret|x-app-key|token|access-token)$",
    re.IGNORECASE,
)
AUTH_QUERY_NAMES = re.compile(r"^(api_?key|apikey|key|token|access_?token|auth|signature|sig|client_secret)$", re.IGNORECASE)

# Hosts that are never an app backend (XML namespaces, licences, store links).
NOISE_HOSTS = re.compile(
    r"^(schemas\.android\.com|www\.w3\.org|xml\.org|ns\.adobe\.com|schema\.org|www\.apache\.org|"
    r"apache\.org|xmlpull\.org|java\.sun\.com|xml\.apache\.org|purl\.org|www\.example\.com|example\.com|"
    r"localhost|play\.google\.com|market\.android\.com|developer\.android\.com|"
    r"(.*\.)?googleapis\.com/auth)$",
    re.IGNORECASE,
)

_RETROFIT = re.compile(
    r"@(?:retrofit2\.http\.)?(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s*\(\s*(?:value\s*=\s*)?\"([^\"]*)\"\s*\)"
)
_RETROFIT_HTTP = re.compile(r"@(?:retrofit2\.http\.)?HTTP\s*\(([^)]*)\)")
_RETROFIT_HEADER = re.compile(r"@(?:retrofit2\.http\.)?Header\s*\(\s*\"([^\"]+)\"")
_RETROFIT_HEADERS = re.compile(r"@(?:retrofit2\.http\.)?Headers\s*\(([^)]*)\)")
_RETROFIT_QUERY = re.compile(r"@(?:retrofit2\.http\.)?Query(?:Name)?\s*\(\s*(?:value\s*=\s*)?\"([^\"]+)\"")
_RETROFIT_QUERYMAP = re.compile(r"@(?:retrofit2\.http\.)?QueryMap\b")
_BASE_URL = re.compile(r"\.baseUrl\(\s*\"([^\"]+)\"")
_JAVA_CONST = re.compile(
    r"\bString\s+([A-Za-z_$][\w$]*)\s*=\s*\"((?:https?|wss?)://[^\"]*|/[^\"]*)\"\s*;"
)
_URL_LITERAL_JAVA = re.compile(r"\"((?:https?|wss?)://[^\"\s\\]+)\"")
_URL_LITERAL_ANY = re.compile(r"(?:https?|wss?)://[^\s\"'`<>\\)\]},;$]+")
_OKHTTP_URL = re.compile(r"\.url\(")
_OKHTTP_METHOD = re.compile(r"\.(post|put|delete|patch|head|get)\(|\.method\(\s*\"([A-Z]+)\"")
_HEADER_CALL = re.compile(r"\.(?:addHeader|header|setRequestProperty|put)\(\s*\"([^\"]+)\"\s*,\s*([^;)]*)")
_VOLLEY = re.compile(r"\bnew\s+(?:[\w$]+\.)*(\w*Request)\s*(?:<[^>(]*>)?\s*\(")
_JS_FETCH = re.compile(r"\bfetch\s*\(")
_JS_AXIOS = re.compile(r"\baxios\s*\.\s*(get|post|put|delete|patch|head|options)\s*\(")
_JS_INSTANCE = re.compile(r"\.\s*(get|post|put|delete|patch)\s*\(\s*([\"'`])(/[^\"'`\s]*)\2")
_JS_BASEURL = re.compile(r"\bbase_?URL\s*[:=]\s*([\"'`])((?:https?|wss?)://[^\"'`\s]+)\1", re.IGNORECASE)
_JS_URL_METHOD = re.compile(
    r"\burl\s*:\s*([\"'`])([^\"'`]+)\1\s*,[^{}]{0,200}?\bmethod\s*:\s*([\"'`])(\w+)\3"
    r"|\bmethod\s*:\s*([\"'`])(\w+)\5\s*,[^{}]{0,200}?\burl\s*:\s*([\"'`])([^\"'`]+)\7",
    re.IGNORECASE,
)
_JS_METHOD_OPT = re.compile(r"\bmethod\s*:\s*[\"'`](\w+)[\"'`]", re.IGNORECASE)
# `const API_BASE = "https://..."`, `API_URL: "https://..."`, minified `t="https://..."`.
# Also `window.__API_URL = window.__API_URL || "https://..."` (a default that the host page
# can override).
_JS_URL_CONST = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$.-]{0,60})[\"']?\s*[:=]\s*(?:[\w$.]{1,80}\s*\|\|\s*)?([\"'`])((?:https?|wss?)://[^\"'`\s$]{1,300})\2")
_JS_BASE_NAME = re.compile(r"URL|HOST|BASE|API|ENDPOINT|SERVER|DOMAIN|ORIGIN", re.IGNORECASE)
# Config keys that name a backend ("apiUrl", "BACKEND_HOST"), not any link ("support_url").
_CONFIG_BASE_NAME = re.compile(r"API|BASE|HOST|SERVER|ENDPOINT|BACKEND|DOMAIN|ORIGIN", re.IGNORECASE)
_XML_URL_STRING = re.compile(r"<string\s+name=\"([^\"]{1,80})\"[^>]{0,100}>\s*((?:https?|wss?)://[^<\s]{1,300})\s*</string>")
_JS_WEBSOCKET = re.compile(r"\bnew\s+WebSocket\s*\(")
_PLACEHOLDER_NAME = re.compile(r"\{([A-Za-z_$][\w$]*)\}")
_JS_HEADER_KEY = re.compile(r"(?<![A-Za-z-])[\"']?([A-Za-z-]{1,40})[\"']?\s*:\s*([\"'`][^\"'`]*[\"'`]|[\w$.]+\s*\+)")


def _strip_noise(url: str) -> bool:
    host = re.sub(r"^[a-z]+://", "", url, flags=re.IGNORECASE).split("/", 1)[0].split(":", 1)[0]
    if not host or "{" in host[:1]:
        return False
    return not NOISE_HOSTS.match(host)


def _auth_from_header(name: str, value: str = "") -> list[str]:
    hints = []
    if AUTH_HEADER_NAMES.match(name.strip()):
        hints.append(f"header:{name.strip()}")
        if "bearer" in value.lower():
            hints.append("bearer")
        if "basic" in value.lower() or "Credentials.basic" in value:
            hints.append("basic")
    elif name.lower() == "cookie":
        hints.append("header:Cookie")
    return hints


def _statement_bounds(text: str, pos: int) -> tuple[int, int]:
    start = max(text.rfind(";", 0, pos), text.rfind("{", 0, pos), text.rfind("}", 0, pos)) + 1
    end = text.find(";", pos)
    return start, (len(text) if end == -1 else end + 1)


class _Ctx:
    def __init__(self, src: SourceText):
        self.src = src
        self.idx = LineIndex(src.text)

    def loc(self, pos: int):
        return self.idx.location(self.src.path, pos)


# --- Java ----------------------------------------------------------------------------


def java_constants(text: str) -> dict[str, str]:
    return {m.group(1): m.group(2) for m in _JAVA_CONST.finditer(text)}


def _retrofit(ctx: _Ctx) -> list[ApiCall]:
    text = ctx.src.text
    calls: list[ApiCall] = []
    found: list[tuple[int, str, str]] = [(m.start(), m.group(1), m.group(2)) for m in _RETROFIT.finditer(text)]
    for m in _RETROFIT_HTTP.finditer(text):
        args = m.group(1)
        method = re.search(r"method\s*=\s*\"(\w+)\"", args)
        path = re.search(r"path\s*=\s*\"([^\"]*)\"", args)
        if method:
            found.append((m.start(), method.group(1).upper(), path.group(1) if path else ""))
    for pos, method, path in sorted(found):
        # A Retrofit method starts after the previous declaration (`;`) or the interface's
        # opening brace; `{` inside @Headers({...}) must not cut it short.
        start = max(text.rfind(";", 0, pos), text.rfind("{\n", 0, pos)) + 1
        end = text.find(";", pos)
        decl = text[start : (len(text) if end == -1 else end)]
        hints: list[str] = []
        for h in _RETROFIT_HEADER.finditer(decl):
            hints += _auth_from_header(h.group(1))
        for hs in _RETROFIT_HEADERS.finditer(decl):
            for lit in re.findall(r"\"([^\"]+)\"", hs.group(1)):
                name, _, value = lit.partition(":")
                hints += _auth_from_header(name, value)
        query = [q.group(1) for q in _RETROFIT_QUERY.finditer(decl)]
        hints += [f"query:{q}" for q in query if AUTH_QUERY_NAMES.match(q)]
        target = path or ("{@Url}" if re.search(r"@(?:retrofit2\.http\.)?Url\b", decl) else "/")
        calls.append(
            ApiCall(
                kind="retrofit",
                method=method,
                target=target,
                location=ctx.loc(pos),
                query_params=query + (["{QueryMap}"] if _RETROFIT_QUERYMAP.search(decl) else []),
                auth_hints=sorted(set(hints)),
            )
        )
    return calls


def _header_hints(statement: str) -> list[str]:
    hints: list[str] = []
    for h in _HEADER_CALL.finditer(statement):
        hints += _auth_from_header(h.group(1), h.group(2))
    return hints


def _okhttp(ctx: _Ctx, constants: dict[str, str]) -> list[ApiCall]:
    text = ctx.src.text
    if "okhttp3" not in text and "Request.Builder" not in text:
        return []
    calls = []
    for m in _OKHTTP_URL.finditer(text):
        args = call_args(text, m.end() - 1)
        if not args or len(args) != 1:
            continue
        target, ok = resolve_concat(args[0], constants)
        if not ok or not target:
            continue
        start, end = _statement_bounds(text, m.start())
        stmt = text[start:end]
        method = "GET"
        mm = _OKHTTP_METHOD.search(stmt)
        if mm:
            method = (mm.group(2) or mm.group(1)).upper()
        calls.append(
            ApiCall(kind="okhttp", method=method, target=target, location=ctx.loc(m.start()), auth_hints=sorted(set(_header_hints(stmt))))
        )
    return calls


def _volley(ctx: _Ctx, constants: dict[str, str]) -> list[ApiCall]:
    text = ctx.src.text
    if "volley" not in text.lower():
        return []
    file_hints = []
    if "getHeaders" in text:
        file_hints = _header_hints(text[text.find("getHeaders"):][:3000])
        file_hints += [f"header:{n}" for n in re.findall(r"\"(Authorization)\"", text[text.find("getHeaders"):][:3000])]
        if "Bearer" in text[text.find("getHeaders"):][:3000]:
            file_hints.append("bearer")
    calls = []
    for m in _VOLLEY.finditer(text):
        args = call_args(text, m.end() - 1)
        if not args:
            continue
        method = "GET"
        url_arg = args[0]
        first = args[0].strip()
        num = re.fullmatch(r"(?:[\w.]*Method\.)?(\w+)", first)
        if num and len(args) >= 2:
            name = num.group(1)
            if name.isdigit():
                method = VOLLEY_METHODS.get(int(name), "GET")
                url_arg = args[1]
            elif name.upper() in VOLLEY_METHODS.values():
                method = name.upper()
                url_arg = args[1]
        target, ok = resolve_concat(url_arg, constants)
        if ok and target:
            calls.append(
                ApiCall(kind="volley", method=method, target=target, location=ctx.loc(m.start()), auth_hints=sorted(set(file_hints)))
            )
    return calls


# --- JavaScript ------------------------------------------------------------------------


def _js_options(text: str, args: list[str]) -> tuple[str | None, list[str]]:
    if len(args) < 2:
        return None, []
    opts = args[1]
    mm = _JS_METHOD_OPT.search(opts)
    hints: list[str] = []
    for h in _JS_HEADER_KEY.finditer(opts):
        hints += _auth_from_header(h.group(1), h.group(2))
    return (mm.group(1).upper() if mm else None), hints


_JS_ALIAS = re.compile(r"(?<![\w$.])(?:var|let|const)\s+([A-Za-z_$][\w$]{0,60})\s*=\s*([A-Za-z_$][\w$.]{0,80})\s*[;,\n]")
_WS_REPLACE = re.compile(r"\.replace\(\s*/\^?https?\??(?:\\:)?/[a-z]*\s*,\s*[\"'`](wss?)[:]?[\"'`]\s*\)")


def js_url_constants(text: str) -> dict[str, str]:
    """Names assigned exactly one URL in this bundle. Minified names ("t") are reused by
    many modules, so a name bound to two different URLs is left unresolved. Dotted names
    (`window.__API_URL`) are also known by their last part, and one level of aliasing
    (`var MP = window.__API_URL`) is followed."""
    seen: dict[str, set[str]] = {}
    for m in _JS_URL_CONST.finditer(text):
        name = m.group(1)
        seen.setdefault(name, set()).add(m.group(3))
        if "." in name:
            seen.setdefault(name.rsplit(".", 1)[-1], set()).add(m.group(3))
    consts = {name: next(iter(urls)) for name, urls in seen.items() if len(urls) == 1}
    for m in _JS_ALIAS.finditer(text):
        target = consts.get(m.group(2)) or consts.get(m.group(2).rsplit(".", 1)[-1])
        if target and m.group(1) not in consts:
            consts[m.group(1)] = target
    return consts


def _resolve_js(expr: str, constants: dict[str, str]) -> tuple[str | None, bool]:
    """resolve_concat plus `${API_BASE}/x` template parts that name a URL constant, and
    `BASE.replace(/^http/, "ws")` for WebSocket URLs derived from an HTTP base."""
    ws = None
    m = _WS_REPLACE.search(expr)
    if m:
        ws = m.group(1)
        expr = expr[: m.start()] + expr[m.end() :]
    target, ok = resolve_concat(expr, constants)
    if target and constants:
        def fill(m: re.Match) -> str:
            value = constants.get(m.group(1))
            return value.rstrip("/") if value is not None and m.start() == 0 else m.group()

        target = _PLACEHOLDER_NAME.sub(fill, target, count=1)
    if target and ws and target.startswith("http"):
        target = ws + target[4:]  # what String.replace("http", "ws") does: https -> wss
    return target, ok


def _js(ctx: _Ctx) -> list[ApiCall]:
    text = ctx.src.text
    calls: list[ApiCall] = []
    consts = js_url_constants(text)
    for m in _JS_FETCH.finditer(text):
        args = call_args(text, m.end() - 1)
        if not args:
            continue
        target, ok = _resolve_js(args[0], consts)
        if not ok or not target:
            continue
        method, hints = _js_options(text, args)
        calls.append(ApiCall(kind="js-fetch", method=method or "GET", target=target, location=ctx.loc(m.start()), auth_hints=sorted(set(hints))))
    for m in _JS_WEBSOCKET.finditer(text):
        args = call_args(text, m.end() - 1)
        if not args:
            continue
        target, ok = _resolve_js(args[0], consts)
        if ok and target:
            calls.append(ApiCall(kind="js-websocket", method="GET", target=target, location=ctx.loc(m.start())))
    has_axios = "axios" in text
    for m in _JS_AXIOS.finditer(text):
        args = call_args(text, m.end() - 1)
        if not args:
            continue
        target, ok = _resolve_js(args[0], consts)
        if ok and target:
            _, hints = _js_options(text, [args[0], args[-1]] if len(args) > 1 else args)
            calls.append(ApiCall(kind="js-axios", method=m.group(1).upper(), target=target, location=ctx.loc(m.start()), auth_hints=sorted(set(hints))))
    if has_axios:
        seen = {(c.location.line, c.target) for c in calls}
        for m in _JS_INSTANCE.finditer(text):
            loc = ctx.loc(m.start())
            if (loc.line, m.group(3)) in seen:
                continue
            calls.append(ApiCall(kind="js-axios", method=m.group(1).upper(), target=m.group(3), location=loc))
    for m in _JS_URL_METHOD.finditer(text):
        url = m.group(2) or m.group(8)
        method = (m.group(4) or m.group(6) or "GET").upper()
        if url and method in HTTP_METHODS and (url.startswith("/") or "://" in url):
            calls.append(ApiCall(kind="js-request", method=method, target=url, location=ctx.loc(m.start())))
    return calls


# --- Hermes --------------------------------------------------------------------------

# One string per line. Relative API paths have no call syntax around them in bytecode, so
# only paths that clearly look like API routes are kept (method unknown).
_HERMES_API_PATH = re.compile(
    r"^(/(?:api|rest|graphql|gql|v\d+(?:\.\d+)?|rpc|auth|oauth)(?:/[\w\-.~%{}:]*)*)$", re.MULTILINE | re.IGNORECASE
)


# Any route-shaped string ("/rooms", "/rooms/", "/leaderboard?limit=50"). Template literals
# such as `${API}/rooms/${id}/join` compile to separate pieces ("/rooms/", "/join"), so these
# are only used when the same bundle also holds a URL for the app's own backend.
_HERMES_ROUTE = re.compile(
    r"^(/[A-Za-z0-9_~%{}:@.-]{1,60}(?:/[A-Za-z0-9_~%{}:@.-]{1,60}){0,8}/?)(\?[\w=&.%{}-]{0,120})?$", re.MULTILINE
)
_STATIC_FILE = re.compile(
    r"\.(?:png|jpe?g|gif|webp|svg|ico|ttf|otf|woff2?|js|mjs|cjs|map|css|html?|mp3|mp4|m4a|wav|ogg|"
    r"bundle|hbc|so|dex|apk|xml|txt|md|ts|tsx|jsx|db|sqlite|zip|lottie)$",
    re.IGNORECASE,
)
# Paths that React Native, Metro, Expo and Android use themselves.
_RUNTIME_PATHS = re.compile(
    r"^/(?:status|symbolicate|message|open-url|open-stack-frame|open-in-editor|inspector|json|"
    r"debugger-ui|debugger-proxy|hot|reload|assets|node_modules|index|logs|launch-js-devtools|"
    r"_expo|--|onchange|events|reconnect|data|storage|sdcard|proc|system|dev|tmp|usr|etc|bin|"
    r"android_asset|android_res|private|var|mnt|cache|files|Users|home|Library|"
    r"\.well-known|favicon|robots|manifest|sw|static|public|src|lib|dist|build)(?:/|\?|$)",
    re.IGNORECASE,
)


_SAMPLE_SEGMENTS = frozenset(
    "foo bar baz foobar qux path to full acme example examples sample fixtures __tests__ _sitemap build "
    "_flight 404 non-existent normalized directory android ios app src main res drawable".split()
)


def _sample_path(path: str) -> bool:
    """Doc/test strings from libraries ("/foo/bar", "/LOCATION", "/__tests__/fixtures/"),
    module paths ("/expo-router/build/views/Navigator") and dot segments ("/.")."""
    segs = [x for x in path.split("/") if x and x != "{param}"]
    if not segs or "__" in path:
        return True
    if any(x in (".", "..") or x.startswith(("expo-", "react-native", "@")) for x in segs):
        return True
    if segs[0].isupper() and len(segs[0]) > 1:
        return True
    return any(x.lower() in _SAMPLE_SEGMENTS for x in segs)


def _hermes_paths(ctx: _Ctx, broad: bool = False) -> list[ApiCall]:
    text = ctx.src.text
    calls = [
        ApiCall(kind="js-hermes-path", method=None, target=m.group(1), location=ctx.loc(m.start()))
        for m in _HERMES_API_PATH.finditer(text)
    ]
    if not broad:
        return calls
    seen = {c.target for c in calls}
    for m in _HERMES_ROUTE.finditer(text):
        path, query = m.group(1), m.group(2) or ""
        if (_STATIC_FILE.search(path) or _RUNTIME_PATHS.match(path) or _sample_path(path)
                or path.count("{") != path.count("}")):
            continue
        if path.endswith("/") and len(path) > 1:
            path += "{param}"  # "/rooms/" + id
        if path in seen:
            continue
        seen.add(path)
        params = [q.split("=", 1)[0] for q in query.lstrip("?").split("&") if q]
        calls.append(ApiCall(kind="js-hermes-path", method=None, target=path, location=ctx.loc(m.start()), query_params=params))
    return calls


_API_PREFIX = re.compile(r"^/(?:api|rest|graphql|gql|v\d+(?:\.\d+)?|rpc|auth|oauth)(?:[/?]|$)", re.IGNORECASE)


def _hermes_pairing(src: SourceText, calls: list[ApiCall], bases: list[BaseUrl]) -> None:
    """Use the per-function string map to set each path's HTTP method and, when a base URL
    is loaded by the same function or one that encloses it, make the path absolute."""
    code = src.code
    if code is None:
        return
    lines = src.text.split("\n")
    method_ids = {i: s for i, s in enumerate(lines) if s in HTTP_METHODS}
    fetch_ids = {i for i, s in enumerate(lines) if s in ("fetch", "axios", "XMLHttpRequest")}
    option_ids = {i for i, s in enumerate(lines) if s == "method"}
    body_ids = {i for i, s in enumerate(lines) if s == "body"}
    api_path_ids = {i for i, s in enumerate(lines) if _API_PREFIX.match(s)}
    verb_ids = {i: s.upper() for i, s in enumerate(lines) if s in ("get", "post", "put", "patch", "delete")}
    base_ids = {b.location.line - 1: b.url for b in bases if b.location.line >= 1}

    for call in calls:
        sid = call.location.line - 1
        funcs = code.functions_using(sid)
        if not funcs:
            continue
        used = set().union(*(code.strings_by_func[f] for f in funcs))
        methods = {method_ids[i] for i in used if i in method_ids}
        # A screen that navigates to "/search" and fetches "/api/search" uses both strings:
        # the method belongs to the API path only.
        if call.method is None and not (sid not in api_path_ids and used & api_path_ids):
            verbs = {verb_ids[i] for i in used if i in verb_ids}
            if len(methods) == 1:
                call.method = methods.pop()
            elif not methods and used & fetch_ids and used & body_ids:
                call.method = "POST"  # fetch() with a body cannot be GET; POST is the usual one
            elif not methods and used & fetch_ids and not used & option_ids:
                call.method = "GET"  # fetch() without options
            elif not methods and len(verbs) == 1 and not used & fetch_ids:
                call.method = verbs.pop()  # axios-style client: api.get("/v3/feed")
        if call.target.startswith("/"):
            found = None
            for f in funcs:
                for anc in code.ancestors(f):
                    hits = [base_ids[i] for i in code.strings_by_func[anc] if i in base_ids]
                    if hits:
                        found = sorted(set(hits))
                        break
                if found:
                    break
            if found and len(found) == 1:
                call.target = found[0].rstrip("/") + call.target


# A string-table entry that is itself a web page or script (a WebView's HTML, an injected
# script): `<script>window.__API_URL="https://..."</script>`, `new WebSocket(...)`.
_EMBEDDED_CODE = re.compile(r"<script|\bfetch\s*\(|new\s+WebSocket\s*\(|XMLHttpRequest|_URL\s*=", re.IGNORECASE)
_JS_PATH_LITERAL = re.compile(r"[\"'`](/[A-Za-z0-9_][\w\-.~%{}:@]{0,60}(?:/[\w\-.~%{}:@]{0,60}){0,8})[\"'`?]")


def _embedded_sources(src: SourceText) -> list[tuple[int, SourceText]]:
    """(line, code) for Hermes strings that hold HTML or JavaScript."""
    out = []
    for i, line in enumerate(src.text.split("\n")):
        if len(line) >= 60 and _EMBEDDED_CODE.search(line):
            code = line.replace("\\n", "\n").replace('\\"', '"').replace("\\\\", "\\")
            out.append((i + 1, SourceText("js", src.path, code)))
    return out


def _embedded_bases(src: SourceText) -> list[BaseUrl]:
    out = []
    for line, code in _embedded_sources(src):
        for b in find_base_urls(code):
            b.location = SourceLocation(file=src.path, line=line, snippet=b.location.snippet)
            out.append(b)
    return out


def _embedded_calls(src: SourceText) -> list[ApiCall]:
    """fetch / WebSocket / path literals inside embedded HTML or JS. Paths are kept only
    when the same code names a backend URL."""
    out: list[ApiCall] = []
    for line, code in _embedded_sources(src):
        ctx = _Ctx(code)
        calls = _js(ctx)
        if _has_app_backend(find_base_urls(code)):
            known = {c.target for c in calls}
            resolved = [c.target for c in calls]
            for m in _JS_PATH_LITERAL.finditer(code.text):
                path = m.group(1)
                if (_STATIC_FILE.search(path) or _RUNTIME_PATHS.match(path) or _sample_path(path)
                        or path in known or path.count("{") != path.count("}")):
                    continue
                if any(path in t for t in resolved):
                    continue  # a piece of a call already resolved above ("/room/" in .../room/{id}/ws)
                if path.endswith("/") and len(path) > 1:
                    path += "{param}"
                known.add(path)
                calls.append(ApiCall(kind="js-embedded-path", method=None, target=path, location=ctx.loc(m.start())))
        for c in calls:
            c.location = SourceLocation(file=src.path, line=line, snippet=c.location.snippet)
        out += calls
    return out


def _has_app_backend(bases: list[BaseUrl]) -> bool:
    from apkscope.hosts import is_third_party, is_valid_host

    for b in bases:
        host = re.sub(r"^[a-z]+://", "", b.url, flags=re.IGNORECASE).split("/", 1)[0].split(":", 1)[0].lower()
        if is_valid_host(host) and not is_third_party(host) and not NOISE_HOSTS.match(host):
            return True
    return False


# --- entry points ----------------------------------------------------------------------


def find_base_urls(src: SourceText) -> list[BaseUrl]:
    ctx = _Ctx(src)
    out = [BaseUrl(url=m.group(1), kind="retrofit-baseurl", location=ctx.loc(m.start())) for m in _BASE_URL.finditer(src.text)]
    if src.kind in ("js", "hermes"):
        out += [BaseUrl(url=m.group(2), kind="js-baseurl", location=ctx.loc(m.start())) for m in _JS_BASEURL.finditer(src.text)]
    if src.kind == "java":
        for m in _JAVA_CONST.finditer(src.text):
            name, value = m.group(1), m.group(2)
            if "://" in value and re.search(r"URL|HOST|BASE|API|ENDPOINT|SERVER|DOMAIN", name, re.IGNORECASE):
                out.append(BaseUrl(url=value, kind="constant", location=ctx.loc(m.start())))
    if src.kind == "js":
        for m in _JS_URL_CONST.finditer(src.text):
            if _JS_BASE_NAME.search(m.group(1)):
                out.append(BaseUrl(url=m.group(3), kind="js-baseurl", location=ctx.loc(m.start())))
    if src.kind == "resource":
        # Expo app.config (expo.extra.apiUrl), JSON/properties config, strings.xml api_url.
        for m in _JS_URL_CONST.finditer(src.text):
            if _CONFIG_BASE_NAME.search(m.group(1)):
                out.append(BaseUrl(url=m.group(3), kind="config", location=ctx.loc(m.start())))
        for m in _XML_URL_STRING.finditer(src.text):
            if _CONFIG_BASE_NAME.search(m.group(1)):
                out.append(BaseUrl(url=m.group(2), kind="config", location=ctx.loc(m.start())))
    if src.kind == "hermes":
        out += _embedded_bases(src)
        # The string table has no syntax; treat obvious API roots as base URLs.
        for m in re.finditer(r"^(https?://[^\s/]+(?:/api(?:/v\d+)?|/v\d+)?/?)$", src.text, re.MULTILINE):
            out.append(BaseUrl(url=m.group(1), kind="js-baseurl", location=ctx.loc(m.start())))
    return [b for b in out if _strip_noise(b.url)]


def find_calls(src: SourceText, global_constants: dict[str, str] | None = None) -> list[ApiCall]:
    ctx = _Ctx(src)
    calls: list[ApiCall] = []
    if src.kind == "java":
        constants = {**(global_constants or {}), **java_constants(src.text)}
        calls += _retrofit(ctx)
        calls += _okhttp(ctx, constants)
        calls += _volley(ctx, constants)
        literal_re = _URL_LITERAL_JAVA
    elif src.kind == "js":
        calls += _js(ctx)
        literal_re = _URL_LITERAL_ANY
    elif src.kind == "hermes":
        bases = find_base_urls(src)
        calls += _hermes_paths(ctx, broad=_has_app_backend(bases))
        _hermes_pairing(src, calls, bases)
        calls += _embedded_calls(src)
        literal_re = _URL_LITERAL_ANY
    else:
        literal_re = _URL_LITERAL_ANY
    seen = {(c.location.line, c.target) for c in calls}
    for m in literal_re.finditer(src.text):
        url = (m.group(1) if m.groups() else m.group()).rstrip(".")
        loc = ctx.loc(m.start())
        if (loc.line, url) in seen or not _strip_noise(url):
            continue
        seen.add((loc.line, url))
        calls.append(ApiCall(kind="url-literal", method=None, target=url, location=loc))
    return [c for c in calls if c.target.startswith("/") or c.target.startswith("{") or _strip_noise(c.target) or "://" not in c.target]


def find_global_auth(src: SourceText) -> list[str]:
    """Auth headers added for every request, typically by an OkHttp interceptor."""
    text = src.text
    if src.kind == "java" and ("Interceptor" in text and "okhttp3" in text):
        hints: list[str] = []
        for m in re.finditer(r"\bintercept\s*\(", text):
            brace = text.find("{", m.end())
            close = matching_paren(text, brace) if brace != -1 else -1
            body = text[m.start() : close if close != -1 else m.start() + 1500]
            hints += _header_hints(body)
            if re.search(r"\"Bearer\s", body):
                hints.append("bearer")
        return list(dict.fromkeys(hints)) if any(h.startswith("header:") for h in hints) else []
    if src.kind == "js" and "interceptors" in text and re.search(r"Authorization", text):
        return ["header:Authorization"] + (["bearer"] if re.search(r"Bearer\s", text) else [])
    return []
