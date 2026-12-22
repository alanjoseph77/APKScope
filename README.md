# APKScope

APKScope analyses an Android APK and the server APIs it talks to. It decompiles the app
with jadx, reads the manifest with androguard, pulls out the backend endpoints and hardcoded
secrets, builds an endpoint inventory, and (only when you ask, against hosts you confirm)
runs active API checks mapped to the **OWASP API Security Top 10 (2023)**. Results come out
as a severity-ranked report in JSON or PDF, through a CLI or a React dashboard.

> ## Ethics and legal note
>
> APKScope is for security research on apps **you own or are explicitly authorised to test**.
> Decompiling apps and probing servers without permission may break computer-misuse and
> copyright laws and the app's terms of service.
>
> - Static analysis (features 1 to 3) never contacts the app's servers.
> - Active checks are **off by default**. They run only against hosts you confirm, after you
>   **prove you control them** with a DNS record or a file on the server (see
>   [Proving you own a host](#proving-you-own-a-host)), and only when you press **Run** or
>   run `apkscope check`.
> - Active checks send **only GET, HEAD and OPTIONS** requests, so they cannot create,
>   change or delete data. They respect a hard request budget and a delay between requests,
>   and never follow redirects to other hosts.
> - Auth headers you supply for a test account are used in memory and **never stored**.
> - Secrets are **redacted** everywhere APKScope stores or shows them.
>
> Findings are leads to verify, not proof of exploitability. You are responsible for staying
> within your scope.

## Features

| # | Feature | Where |
|---|---------|-------|
| 1 | Upload an APK **or an Android App Bundle (.aab)**, decompile with jadx, read the manifest (androguard for APKs, protobuf decoding for bundles): package, permissions, exported components, deep links, network security config, cleartext traffic | `analysis/` |
| 2 | Extract server API details: base URLs, paths and methods from Retrofit, OkHttp, Volley and React Native `fetch`/`axios` bundles (Hermes too); hardcoded keys, tokens and secrets (provider regexes + entropy check) | `extraction/` |
| 3 | Endpoint inventory: host, path, method, guessed auth (Bearer, API key, Basic, none) with evidence, every file:line | `inventory.py` |
| 4 | Active checks on confirmed hosts: missing auth, BOLA (ID swap), rate limiting, verbose errors, CORS, HTTP vs HTTPS | `checks/` |
| 5 | Report with severity, OWASP category, evidence and fix advice, exported as JSON and PDF | `reporting/` |
| 6 | Dashboard: upload, endpoint table with filters, host confirmation and check runner, findings, report download | `frontend/` |
| 7 | Risk score (0 to 100), finding review (confirmed, false positive, risk accepted, fixed) remembered per app, and **compare two builds** to see new endpoints, findings, secrets and permissions | `triage.py` |

## Install

APKScope runs on your own computer: APKs and results never leave it. You need
**Python 3.11 or newer**; the installer fetches everything else (jadx, and a Java runtime
if you do not have Java 11+).

**macOS / Linux**

```bash
curl -fsSL https://raw.githubusercontent.com/alanjoseph77/APKScope/main/install.sh | sh
```

**Windows (PowerShell)**

```powershell
irm https://raw.githubusercontent.com/alanjoseph77/APKScope/main/install.ps1 | iex
```

**Docker** (nothing else to install)

```bash
docker run --rm -p 8000:8000 -v apkscope-data:/data ghcr.io/alanjoseph77/apkscope
```

Then start it and open <http://127.0.0.1:8000>:

```bash
apkscope serve
```

Upload an `.apk` or `.aab`, wait for the scan, and browse endpoints, secrets and findings.
`apkscope doctor` tells you if anything is missing; `apkscope setup` fixes it.

<details>
<summary>Other ways to install</summary>

- **pipx**, from a release: `pipx install <wheel URL from the Releases page>` then
  `apkscope setup`.
- **pip in a virtualenv**: `pip install <wheel URL>` then `apkscope setup`.
- **Updating**: run the install command again.
- **Uninstalling**: delete `~/.apkscope` (`%USERPROFILE%\.apkscope` on Windows) and the
  `apkscope` link in `~/.local/bin`.

Your scans, the database and the downloaded tools live in `~/.apkscope`
(set `APKSCOPE_DATA_DIR` to move them).
</details>

## Proving you own a host

Active checks only run against hosts you have proved you control, the same way services
like Google Search Console verify a domain. When you confirm a host, APKScope shows a
token for it. Publish it in **one** of these ways:

| Method | What to add |
|---|---|
| DNS | A TXT record on `_apkscope.<host>` (or on a parent domain, e.g. `_apkscope.example.com` covers `api.example.com`) with the value `apkscope-verify=<token>` |
| File | Serve the token as plain text at `https://<host>/.well-known/apkscope-verify.txt` |

Then click **Verify and confirm** (or run `apkscope confirm SCAN HOST`). A proof is
remembered for 30 days. `localhost` and private network addresses (10.x, 192.168.x, ...)
need no proof, so you can test a staging server on your own network. `apkscope verify SCAN HOST`
prints the token and instructions.

## Development setup

Requirements: Python 3.11+, Java 11+ (for jadx), Node 18+ (to build the dashboard).

```bash
git clone https://github.com/alanjoseph77/APKScope.git && cd APKScope
python3.11 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
apkscope setup                               # downloads jadx (and Java if missing)
apkscope doctor

# Dashboard: build once, then `apkscope serve` serves it at /
cd frontend && npm ci && npm run build && cd ..
# or run the dev server with hot reload: npm run dev (proxies /api to :8000)
```

To publish a release, bump `version` in `pyproject.toml` and `apkscope/__init__.py`
and push to `main`. GitHub Actions creates the `vX.Y.Z` release, builds the wheel with the dashboard inside,
attaches it to a GitHub release, and pushes the Docker image to
`ghcr.io/alanjoseph77/apkscope`. `python scripts/build_release.py` builds the same wheel
locally.

Settings come from `APKSCOPE_*` environment variables (or a `.env` file):

| Variable | Default | Meaning |
|---|---|---|
| `APKSCOPE_DATA_DIR` | `~/.apkscope` | Uploaded APKs, jadx output, tools, SQLite DB (an existing `./data` database is still used) |
| `APKSCOPE_JADX_PATH` | `jadx` | jadx executable name or path (falls back to the copy from `apkscope setup`) |
| `APKSCOPE_JADX_TIMEOUT_SECONDS` | `900` | Kill jadx after this long (partial output is kept) |
| `APKSCOPE_JADX_THREADS` | `4` | jadx `--threads-count` |
| `APKSCOPE_JADX_EXTRA_ARGS` | `[]` | JSON list, e.g. `'["--deobf"]'` |
| `APKSCOPE_MAX_UPLOAD_MB` | `300` | Upload size limit |
| `APKSCOPE_FRONTEND_DIR` | bundled, else `frontend/dist` | Built dashboard served at `/` |
| `APKSCOPE_MAX_SOURCE_FILE_MB` | `2` | Decompiled Java files and resources above this are skipped (and counted) |
| `APKSCOPE_MAX_BUNDLE_MB` | `64` | JS / Hermes bundles above this are skipped |
| `APKSCOPE_EXTRACTION_TIMEOUT_SECONDS` | `1800` | Stop extraction after this long and keep partial results (`0` = no limit) |
| `APKSCOPE_LOG_LEVEL` | `INFO` | `DEBUG`, `INFO` or `WARNING` for the `apkscope` log lines |

While a scan runs, the dashboard shows the current stage and a progress bar
(files done out of total during extraction), and the server log prints each stage,
a line every 500 files, and a warning for any file that takes more than 5 seconds.
A scan always ends in `done` or `failed`: if the server is stopped mid-scan, the scan
is marked failed ("Interrupted…") on the next start, so you can click Re-run.

### Windows (development)

The one-line installer above is the easy route. For a source checkout, install
[Python 3.11+](https://www.python.org/downloads/windows/) (tick "Add python.exe to PATH")
and [Git](https://git-scm.com/download/win), then in PowerShell:

```powershell
git clone https://github.com/alanjoseph77/APKScope.git
cd APKScope
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1          # if blocked: Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
pip install -e ".[dev]"
apkscope setup                        # jadx (and Java if missing) go into %USERPROFILE%\.apkscope\tools
apkscope scan C:\path\to\app.apk
```

In cmd.exe use `.venv\Scripts\activate.bat` instead of the Activate.ps1 line.
Settings work the same way, e.g. `set APKSCOPE_DATA_DIR=D:\apkscope-data`. To build the
dashboard, install [Node.js](https://nodejs.org/) and run `cd frontend && npm ci && npm run build`.

### Docker

The image builds the dashboard, installs jadx and a JRE, and runs as a non-root user.
Released images are at `ghcr.io/alanjoseph77/apkscope`; to build your own:

```bash
docker build -t apkscope .
docker run --rm -p 8000:8000 -v apkscope-data:/data apkscope            # dashboard + API on :8000
docker run --rm -v "$PWD:/work" -v apkscope-data:/data apkscope scan /work/app.apk
```

## Usage

### Dashboard

- **Scans**: drop an `.apk` or `.aab`; every scan shows its risk score and severity mix.
- **Findings**: filter by severity, OWASP category or review state, and mark each finding
  *Confirmed*, *False positive*, *Risk accepted* or *Fixed* with a note. Verdicts are kept per
  app, so they carry over to re-runs and new versions; false positives and fixed items leave
  the risk score.
- **Endpoints**: split into API, assets, app routes, own-repo files and docs links, each with
  a confidence level (high: the full URL is in the code; low: the base URL was guessed).
  Copy a URL or a ready `curl` command, or export CSV.
- **Secrets**: provider-format keys are high confidence; generic `key = value` matches are
  rated by randomness, and low-confidence ones are hidden until you ask.
- **Compare**: pick an older and a newer build to see what changed.
- Works on phones, with light and dark themes.

`apkscope serve` and open http://127.0.0.1:8000. For frontend development run
`npm run dev` in `frontend/` (Vite on :5173, proxying `/api` to :8000).

| Scans | Overview | Findings |
|---|---|---|
| ![Scans](docs/dashboard-scans.png) | ![Overview](docs/dashboard-overview.png) | ![Findings](docs/dashboard-findings.png) |

| Endpoints | Hosts & active checks | Compare |
|---|---|---|
| ![Endpoints](docs/dashboard-endpoints.png) | ![Hosts](docs/dashboard-hosts.png) | ![Compare](docs/dashboard-compare.png) |

### CLI

```bash
apkscope scan app.apk                         # manifest, jadx, endpoints, secrets, static findings
apkscope scan app-release.aab                 # same for an App Bundle (Play Store / Expo EAS build)
apkscope scan app.apk --no-decompile          # manifest + JS bundles only (seconds)
apkscope scan app.apk -o result.json --pdf report.pdf
apkscope scan app.apk --json | jq '.endpoints[] | select(.likely_api) | .method + " " + .host + .path'

apkscope hosts 1                              # hosts found in scan #1
apkscope verify 1 api.example.com             # shows the ownership token to publish
apkscope confirm 1 api.example.com --i-am-authorised   # checks the proof, then confirms
apkscope check 1 -H api.example.com --auth-header "Authorization: Bearer <test-account-token>"
apkscope report 1 --format pdf -o report.pdf
apkscope serve --port 8000                    # dashboard at /, Swagger UI at /docs
apkscope setup                                # download jadx (and Java if missing)
apkscope doctor                               # check the install
```

### API

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/api/scans?decompile=true` | Upload an APK (multipart `file`); returns `202`, work runs in the background |
| `GET` | `/api/scans`, `/api/scans/{id}` | List scans; status, manifest, decompile and extraction stats |
| `POST` | `/api/scans/{id}/rerun` | Re-run the static pipeline (host confirmations are kept) |
| `DELETE` | `/api/scans/{id}` | Delete a scan and everything derived from it |
| `GET` | `/api/scans/{id}/endpoints` | Inventory; filters `host`, `method`, `auth`, `source`, `likely_api`, `q` |
| `GET` | `/api/scans/{id}/hosts`, `/secrets` | Hosts (with confirmation state) and redacted secrets |
| `POST` | `/api/scans/{id}/hosts/{host_id}/confirm` | `{"confirmed": true, "authorised": true}` |
| `POST` | `/api/scans/{id}/checks` | Start active checks on confirmed hosts (`403` otherwise) |
| `GET` | `/api/scans/{id}/checks[/{run_id}]` | Run status, request count, log |
| `GET` | `/api/scans/{id}/findings` | Findings; filters `source`, `severity`, `owasp` |
| `GET` | `/api/scans/{id}/report.json`, `/report.pdf` | Report downloads |
| `GET` | `/api/health` | Version and jadx availability |

## How it works

### Static analysis

- **Manifest** (androguard): exported state is resolved the way Android does it (explicit
  flag, implied by an intent filter, pre-API-17 provider default). Cleartext traffic is
  resolved in platform order: network security config, then `usesCleartextTraffic`, then
  the target-SDK default. The `@xml/...` config reference is resolved through the resource
  table, so obfuscated resource names still work.
- **Sources**: app code from jadx (`--show-bad-code --no-imports`), skipping well-known
  library packages; `strings.xml` and raw config files; JS bundles read straight from
  `assets/`. Hermes bytecode (React Native's default since 0.70) is read by parsing its string
  table (bytecode 70 through 98, including the newer Hermes V1 compiler),
  including UTF-16 and long strings; API-looking paths in it (`/api/...`, `/v2/...`)
  are joined to the bundle's base URL. When the bundle also holds a URL for the app's own
  backend, other route-shaped strings (`/rooms`, `/rooms/` + id, `/leaderboard?limit=`) are
  kept too, because template literals like `` `${API}/rooms/${id}/join` `` compile to separate
  pieces. Runtime paths (Metro, Expo, Android file paths) and library doc samples are skipped.
- **Hermes bytecode map**: for bytecode 96 and 98 the functions are decoded too (opcode
  tables generated from Hermes' `BytecodeList.def`), so APKScope knows which strings each
  function uses, including object literals such as `{method: "POST"}`. A path gets the HTTP
  method used next to it (`fetch()` with no options is `GET`, with a `body` but no literal
  method it is `POST`; `api.get("/x")` is `GET`) and
  the base URL loaded by the same or an enclosing function. Other versions fall back to the
  string table only, with methods left `UNKNOWN`.
- **Embedded web code**: a Hermes string that is itself HTML or JavaScript (a WebView page,
  an injected script) is scanned like a JS bundle: `window.__API_URL = window.__API_URL ||
  "https://..."` becomes a base URL, and `fetch(...)`, `new WebSocket(BASE.replace(/^http/,
  "ws") + "/room/" + id)` and path literals in it are resolved against it.
- **App routes**: deep-link paths and route-shaped strings without an API marker next to
  `/api/...` paths (`/experiments` beside `/api/experiments`) are tagged "app route" and are
  not counted as API endpoints.
- **Base URLs** also come from config shipped in `assets/` (Expo's `app.config` with
  `extra.apiUrl`, JSON / properties files) and from `strings.xml` entries such as
  `api_base_url`. If the app names no backend at all, relative paths are joined to the
  verified (`autoVerify`) deep-link host from the manifest and marked as inferred. When
  several base URLs compete, a base on a verified app-link host is preferred; the endpoint
  is marked "base?" and lists the other candidates.
- **Library code**: jadx output in well-known library packages (androidx, kotlin, okhttp,
  com.facebook, ...) is skipped on purpose. The Overview shows "N of M Java files" and which
  packages were skipped.
- **Your own repository**: GitHub / GitLab / Bitbucket URLs whose owner or repository
  matches the app's package or name (e.g. `.../Highland-Trails-Offroad/...` for
  `com.highlandtrails.offroad`) are tagged "own repo" instead of third-party.
- **Hosts**: junk hostnames from string tables (`*`, `e`, `hostname`, `placeholder.base`,
  `*.example`, `*.local`) are dropped. Docs, source-hosting and SDK hosts (react.dev,
  reactnative.dev, docs.expo.dev, github.com, ...) are tagged **third-party**: they stay in
  the inventory but never become base URLs or findings. "Non-prod" looks only at the part of
  the name the app owner chose, so `.dev` domains and platforms such as `workers.dev` or
  `vercel.app` are not flagged on their own (`myapp-staging.workers.dev` still is).
- **Secrets in resources**: only the default `values/strings.xml` is scanned (translations
  repeat it), and UI labels (`password_toggle_content_description`, `mtrl_*`, `*_hint`,
  `*_title`) and non-ASCII values are ignored.
- **API calls**: Retrofit annotations (including `@HTTP`, `@Headers`, `@Header`, `@Query`),
  OkHttp `Request.Builder` chains (method from `.post()`/`.method()`), Volley request
  constructors (numeric method codes), `fetch`, `axios.<verb>`, `axios.create({baseURL})`
  instances, `new WebSocket(...)` and `{url, method}` configs. Template literals such as
  `` `${API_BASE}/rooms` `` resolve through URL constants in the same bundle. String concatenation is resolved through constants
  across files (`ApiConfig.BASE_URL + "users/" + id` becomes `https://…/users/{id}`).
- **Auth guess**: call-site evidence (`Authorization`/`X-Api-Key` headers, `api_key` query
  params, `Bearer`/`Basic` values) wins; otherwise auth added by an OkHttp interceptor or
  axios interceptor applies.
- **Secrets**: provider patterns (AWS, Stripe, GitHub, Slack, SendGrid, Twilio, Mailgun,
  Google, FCM, JWTs, private keys, credentials in URLs) plus a generic `key = "value"` rule
  that requires Shannon entropy of at least 3.5 and drops placeholders.

### App Bundles (.aab)

Play Store and Expo (EAS) builds are often only available as `.aab`. APKScope accepts them
everywhere an APK is accepted (upload, `apkscope scan app.aab`):

- the protobuf manifest at `base/manifest/AndroidManifest.xml` is decoded (aapt2
  `Resources.proto` format) and analysed like an APK manifest; components declared by
  feature modules (`<module>/manifest/AndroidManifest.xml`) are merged in;
- the network security config is read from `base/res/xml/` (also protobuf);
- jadx decompiles the bundle directly, including every module's `dex/`;
- JS bundles are picked up from `base/assets/` and feature-module `assets/`, so the
  Hermes bundle of an Expo app is analysed too.

### Active checks

| Check | OWASP API 2023 | What it does |
|---|---|---|
| `transport` | API8 Security Misconfiguration | Requests `http://`; flags a non-redirecting answer, and missing HSTS on HTTPS |
| `missing_auth` | API2 Broken Authentication | Calls endpoints the app authenticates, without credentials; flags 2xx with a body |
| `bola` | API1 Broken Object Level Authorization | With your test-account header, requests adjacent IDs; flags two different 2xx JSON objects |
| `cors` | API8 Security Misconfiguration | Sends a foreign `Origin`; flags reflection or `null`, rated high with credentials |
| `verbose_errors` | API8 Security Misconfiguration | Sends malformed IDs and unknown paths; matches stack traces, SQL errors and debug pages |
| `rate_limit` | API4 Unrestricted Resource Consumption | Sends a short burst; flags no 429 and no rate-limit headers |

Only `GET`/`UNKNOWN` endpoints are requested directly; endpoints with other methods are
used only for an `OPTIONS` CORS preflight. Static findings add API2 (hardcoded secrets),
API8 (cleartext endpoints and transport config) and API9 (non-production hosts in a release
build).

## Sample output

Endpoint inventory and secrets from `apkscope scan` (the test fixture app):

```
                           Hosts (5)                            
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━┳━━━━━━━━━━┓
┃ Host                        ┃ Schemes ┃ Endpoints ┃ Non-prod ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━╇━━━━━━━━━━┩
│ api.example-shop.io         │ https   │ 7         │          │
│ rn.example-shop.io          │ https   │ 4         │          │
│ help.example-shop.io        │ https   │ 1         │          │
│ legacy.example-shop.io      │ http    │ 1         │          │
│ staging-api.example-shop.io │ https   │ 1         │ yes      │
└─────────────────────────────┴─────────┴───────────┴──────────┘
                                  API endpoints (13 of 14 URLs)                                  
┏━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Method ┃ URL                                               ┃ Auth    ┃ Found in               ┃
┡━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━┩
│ GET    │ https://api.example-shop.io/v1/cart/{id}          │ bearer  │ NetworkModule.java:28  │
│ POST   │ https://api.example-shop.io/v1/feedback           │ bearer  │ NetworkModule.java:27  │
│ POST   │ https://api.example-shop.io/v1/login              │ bearer  │ ApiService.java:8      │
│ DELETE │ https://api.example-shop.io/v1/orders/{orderId}   │ bearer  │ ApiService.java:15     │
│ GET    │ https://api.example-shop.io/v1/products           │ api_key │ ApiService.java:12     │
│ GET    │ https://api.example-shop.io/v1/users/{id}         │ bearer  │ ApiService.java:5      │
│ POST   │ https://api.example-shop.io/v2/ping/{userId}      │ bearer  │ NetworkModule.java:21  │
│ GET    │ http://legacy.example-shop.io/status              │ bearer  │ NetworkModule.java:22  │
│ GET    │ https://rn.example-shop.io/api/v3/feed            │ bearer  │ index.android.bundle:2 │
│ POST   │ https://rn.example-shop.io/api/v3/items/{id}/like │ bearer  │ index.android.bundle:2 │
```

One finding from `apkscope report 1` (JSON):

```json
{
  "id": 19,
  "source": "active",
  "rule_id": "ACTIVE_CORS_MISCONFIG",
  "severity": "high",
  "title": "CORS policy trusts any origin with credentials",
  "description": "The server reflects an arbitrary Origin and allows credentials, so any website a user visits can make authenticated requests and read the responses.",
  "owasp": "API8:2023",
  "owasp_name": "Security Misconfiguration",
  "location": "https://api.example-shop.io/v1/cart/1",
  "endpoint": "https://api.example-shop.io/v1/cart/1",
  "evidence": {
    "response": {
      "request": "GET https://api.example-shop.io/v1/cart/1",
      "status": 200,
      "headers": {
        "content-type": "application/json",
        "access-control-allow-origin": "https://apkscope-cors-probe.invalid",
        "access-control-allow-credentials": "true"
      },
      "body_excerpt": "{\"id\":\"/v1/cart/1\"}",
      "error": null
    },
    "origin_sent": "https://apkscope-cors-probe.invalid"
  },
  "recommendation": "Allow-list exact trusted origins; never reflect the Origin header, never allow 'null', and only send Access-Control-Allow-Credentials for allow-listed origins.",
  "check_run_id": 1
}
```

## Architecture

```mermaid
flowchart LR
    subgraph Clients
        CLI["apkscope CLI (Typer)"]
        UI["Dashboard (React + Vite)"]
    end
    CLI --> P
    UI -->|REST /api| API["FastAPI"]
    API --> P["pipeline.py"]
    API --> CS["checks/service.py"]
    P --> S["storage.py<br/>sha256-named uploads"]
    P --> M["analysis/manifest.py + netsec.py<br/>androguard"]
    P --> D["analysis/decompiler.py<br/>jadx CLI"]
    P --> X["extraction/<br/>API calls + secrets"]
    X --> I["inventory.py<br/>endpoints + hosts + auth guess"]
    I --> R["reporting/<br/>findings, JSON, PDF"]
    CS -->|"confirmed hosts only<br/>GET/HEAD/OPTIONS, budget"| C["checks/<br/>OWASP API Top 10"]
    C --> R
    P --> DB[("SQLite<br/>scans, endpoints, hosts,<br/>secrets, findings, runs")]
    CS --> DB
```

```
APKScope/
├── apkscope/
│   ├── analysis/        manifest.py (androguard), aab.py (App Bundles), netsec.py, decompiler.py (jadx)
│   ├── extraction/      sources.py, api_calls.py, hermes.py, secrets.py, textutil.py
│   ├── inventory.py     endpoints, hosts, auth guessing
│   ├── checks/          http.py (guarded client), rules.py (checks), service.py (runs)
│   ├── reporting/       findings model, report, pdf.py
│   ├── api/             FastAPI app and routes
│   ├── cli.py           scan | hosts | confirm | check | report | serve | doctor
│   ├── db.py, models.py SQLite via SQLAlchemy (with a small forward migration)
│   ├── pipeline.py      scan orchestration shared by API and CLI
│   └── schemas.py       Pydantic models
├── frontend/            React + Vite + TypeScript dashboard
├── tests/               pytest, no network needed
├── scripts/             install_jadx.sh, install_jadx.ps1 (Windows), fetch_sample_apks.sh
├── docs/                screenshots
└── Dockerfile
```

## Tests

```bash
pytest                                # 146 tests; no jadx, APK or network needed
./scripts/fetch_sample_apks.sh        # optional: two small open-source APKs
PATH="$PWD/tools/jadx/bin:$PATH" pytest   # also runs real androguard + jadx tests
cd frontend && npm run typecheck
```

Active checks are tested against an in-process fake API (`httpx.MockTransport`), so the
suite never sends real traffic. Secret-shaped test values are assembled at runtime so the
repository contains nothing that secret scanners would flag.

## Limitations

- Extraction is pattern-based on decompiled code, not a full data-flow analysis: URLs built
  at runtime from remote config, or heavily obfuscated string encryption, will be missed.
- Hermes bundles are not decompiled to JavaScript. Methods and base URLs come from which
  strings a function uses, not from data flow; auth headers set inside Hermes code are not
  detected, and URLs pieced together across modules may get a guessed base.
- Auth style is a guess from code evidence.
- Active check results need manual confirmation, especially BOLA and missing auth on
  endpoints that may be public on purpose.
