# APKScope

APKScope analyses an Android APK and the server APIs it talks to. It decompiles the app,
reads its manifest, pulls out the backend endpoints and secrets the code contains, and
(only when you ask it to, against hosts you confirm) runs active API checks mapped to the
OWASP API Security Top 10 (2023).

> **Ethics and legal note.** APKScope is for security research on apps you own or are
> explicitly authorised to test. Decompiling and probing third-party apps or servers
> without permission may break the law (e.g. computer misuse and copyright statutes) and
> the app's terms. Active checks are off by default, run only against hosts you confirm,
> and only when you press **Run**. You are responsible for staying within your scope.

## Status

| # | Feature | Status |
|---|---------|--------|
| 1 | Upload, jadx decompilation, androguard manifest analysis | **Done** |
| 2 | API extraction (Retrofit, OkHttp, Volley, RN fetch/axios), secrets (regex + entropy) | Planned |
| 3 | Endpoint inventory (host, path, method, auth style, file:line) | Planned |
| 4 | Opt-in active checks mapped to OWASP API Top 10 (2023) | Planned |
| 5 | Report with severity, evidence, fixes; JSON + PDF export | Planned |
| 6 | React + Vite dashboard | Planned |

## Setup

Requirements: Python 3.11+, Java 11+ (for jadx), the jadx CLI.

```bash
python3.11 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
./scripts/install_jadx.sh            # installs jadx into ./tools/jadx
export PATH="$PWD/tools/jadx/bin:$PATH"
apkscope doctor                      # checks jadx, java and the data dir
```

Settings come from `APKSCOPE_*` environment variables (or a `.env` file):

| Variable | Default | Meaning |
|---|---|---|
| `APKSCOPE_DATA_DIR` | `./data` | Uploaded APKs, jadx output, SQLite DB |
| `APKSCOPE_JADX_PATH` | `jadx` | jadx executable name or path |
| `APKSCOPE_JADX_TIMEOUT_SECONDS` | `900` | Kill jadx after this long (partial output is kept) |
| `APKSCOPE_JADX_THREADS` | `4` | jadx `--threads-count` |
| `APKSCOPE_JADX_EXTRA_ARGS` | `[]` | JSON list, e.g. `'["--deobf"]'` |
| `APKSCOPE_MAX_UPLOAD_MB` | `300` | Upload size limit |

### Docker

```bash
docker build -t apkscope .
docker run --rm -p 8000:8000 -v apkscope-data:/data apkscope          # API on :8000
docker run --rm -v "$PWD:/work" -v apkscope-data:/data apkscope scan /work/app.apk
```

## Usage

### CLI

```bash
apkscope scan app.apk                    # manifest + jadx, pretty tables
apkscope scan app.apk --no-decompile     # manifest only (seconds)
apkscope scan app.apk -o result.json     # also write the full result as JSON
apkscope scan app.apk --json | jq .manifest.issues
apkscope serve --port 8000               # API + Swagger UI at http://127.0.0.1:8000/docs
```

### API

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/api/scans?decompile=true` | Upload an APK (multipart field `file`). Returns `202` and the scan; work runs in the background |
| `GET` | `/api/scans` | List scans |
| `GET` | `/api/scans/{id}` | Status, manifest report, decompilation summary |
| `GET` | `/api/scans/{id}/manifest` | Manifest report only (`409` until ready) |
| `POST` | `/api/scans/{id}/rerun` | Run the pipeline again |
| `DELETE` | `/api/scans/{id}` | Delete the scan, its jadx output and (if unused) the APK |
| `GET` | `/api/health` | Version and jadx availability |

```bash
curl -F file=@app.apk http://127.0.0.1:8000/api/scans
curl http://127.0.0.1:8000/api/scans/1 | jq '.status, .manifest.issues[].id'
```

## What feature 1 reports

From the manifest (androguard):

- package, version, min/target SDK, app label
- permissions with protection level (normal / dangerous / signature), and custom permissions the app declares
- every activity, activity-alias, service, receiver and provider, whether it is exported and **why**
  (explicit flag, implied by an intent filter, or the pre-API-17 provider default), its guarding
  permission(s), provider authorities and intent filters
- deep links (`scheme://host/path` from VIEW + BROWSABLE filters), noting App Links (`autoVerify`)
- cleartext traffic: the explicit `usesCleartextTraffic` flag **and** the effective result after
  applying the network security config and the target-SDK default (blocked from API 28)
- the network security config itself: base-config, domain-configs (nested too), trust anchors,
  certificate pins and expiry, debug-overrides. The `@xml/...` reference is resolved through the
  resource table, so renamed/obfuscated resource files are found.

Static issues raised now (folded into the full findings model in feature 5):

| Rule | Severity |
|---|---|
| `MANIFEST_DEBUGGABLE` | high |
| `MANIFEST_CLEARTEXT_ALLOWED` | high if set explicitly, medium if by SDK default |
| `NSC_BASE_CLEARTEXT` | high |
| `NSC_DOMAIN_CLEARTEXT`, `NSC_TRUSTS_USER_CA`, `MANIFEST_TRUSTS_USER_CA_BY_DEFAULT` | medium |
| `MANIFEST_EXPORTED_UNPROTECTED` | high (provider), medium (service/receiver), low (activity; launcher skipped) |
| `MANIFEST_WEAK_COMPONENT_PERMISSION`, `MANIFEST_ALLOW_BACKUP`, `NSC_PINS_EXPIRED` | low |
| `NSC_SINGLE_PIN` | info |

From jadx: Java source count, error count, duration and output paths. jadx often exits
non-zero while still producing usable code; APKScope keeps the output and reports
"finished with N errors; output is usable". JS bundles in `assets/` are listed too, flagged
when they are Hermes bytecode, since React Native apps keep their API calls there.

### Sample output

```
───────────────────────────────────── APKScope scan #1  a2dp.Vol_137.apk ─────────────────────────────────────
SHA-256  fb913cccb0957c5b52caea48c3ef7a3ce1d616219b47eed65482097920fe8cc5
Status   done

a2dp.Vol  A2DP Volume  v2.12.9.2 (137)
minSdk 15  targetSdk 25  debuggable False  allowBackup True
Cleartext HTTP: allowed  (platform default for targetSdk 25)

Permissions: 17 (7 dangerous)
  • android.permission.RECEIVE_SMS
  • android.permission.READ_CONTACTS
  • android.permission.ACCESS_COARSE_LOCATION
  • android.permission.ACCESS_FINE_LOCATION
  • android.permission.WRITE_EXTERNAL_STORAGE
  • android.permission.READ_PHONE_STATE
  • android.permission.GET_ACCOUNTS
                                           Exported components (4)                                            
┏━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Type     ┃ Name                         ┃ Why           ┃ Permission                                       ┃
┡━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ activity │ a2dp.Vol.main                │ intent-filter │ none                                             │
│ service  │ a2dp.Vol.NotificationCatcher │ intent-filter │ android.permission.BIND_NOTIFICATION_LISTENER_S… │
│ receiver │ a2dp.Vol.Starter             │ intent-filter │ none                                             │
│ receiver │ a2dp.Vol.Widget              │ intent-filter │ none                                             │
└──────────┴──────────────────────────────┴───────────────┴──────────────────────────────────────────────────┘
                                           Static issues (4)                                            
┏━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━┓
┃ Severity ┃ Rule                          ┃ Title                                  ┃ Where            ┃
┡━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━┩
│ medium   │ MANIFEST_CLEARTEXT_ALLOWED    │ Cleartext HTTP traffic allowed         │ application      │
│ medium   │ MANIFEST_EXPORTED_UNPROTECTED │ Exported receiver without a permission │ a2dp.Vol.Starter │
│ medium   │ MANIFEST_EXPORTED_UNPROTECTED │ Exported receiver without a permission │ a2dp.Vol.Widget  │
│ low      │ MANIFEST_ALLOW_BACKUP         │ App data can be backed up              │ application      │
└──────────┴───────────────────────────────┴────────────────────────────────────────┴──────────────────┘

Decompiled 508 Java files in 6.29s (jadx 1.5.7) → data/decompiled/1
```

## Architecture

```mermaid
flowchart LR
    subgraph Clients
        CLI["apkscope CLI (Typer)"]
        UI["Dashboard (React + Vite) — feature 6"]
    end
    CLI --> P
    UI -->|REST| API["FastAPI /api"]
    API --> P["pipeline.py"]
    P --> S["storage.py<br/>sha256-named uploads"]
    P --> M["analysis/manifest.py<br/>androguard"]
    M --> N["analysis/netsec.py<br/>network security config"]
    P --> D["analysis/decompiler.py<br/>jadx CLI"]
    P -.-> X["extraction/ — feature 2"]
    X -.-> I["inventory/ — feature 3"]
    I -.-> C["checks/ — feature 4<br/>(confirmed hosts only)"]
    C -.-> R["reporting/ — feature 5"]
    P --> DB[("SQLite<br/>scans")]
```

```
apkscope/
├── apkscope/
│   ├── analysis/        manifest.py (androguard), netsec.py, decompiler.py (jadx)
│   ├── api/             FastAPI app and routes
│   ├── cli.py           apkscope scan | serve | doctor
│   ├── config.py        APKSCOPE_* settings
│   ├── db.py, models.py SQLite via SQLAlchemy
│   ├── pipeline.py      scan orchestration shared by API and CLI
│   ├── schemas.py       Pydantic models for every result
│   └── storage.py       upload validation and storage
├── tests/               pytest (unit tests run without jadx or real APKs)
├── scripts/             install_jadx.sh, fetch_sample_apks.sh
└── Dockerfile
```

## Tests

```bash
pytest                               # unit tests: no jadx or APK needed
./scripts/fetch_sample_apks.sh       # optional: two small open-source APKs
pytest                               # now also runs androguard + jadx integration tests
```
