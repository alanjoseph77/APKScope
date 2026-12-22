"""Run the jadx CLI on an APK and summarise what came out.

jadx often exits non-zero while still producing usable sources ("finished with errors"),
so success is judged by whether a sources directory with code was written.
"""

from __future__ import annotations

import re
import subprocess
import time
import zipfile
from pathlib import Path

from apkscope.analysis.aab import is_asset_path
from apkscope.config import Settings, get_settings
from apkscope.schemas import DecompileResult, JsBundle
from apkscope.tooling import jadx_env

from apkscope.extraction.hermes import HERMES_MAGIC
JS_BUNDLE_HINTS = ("index.android.bundle", ".bundle", ".jsbundle")
_ERRORS_RE = re.compile(r"finished with errors,?\s*count:\s*(\d+)", re.IGNORECASE)


class JadxNotFoundError(RuntimeError):
    pass


def jadx_version(settings: Settings | None = None) -> str | None:
    settings = settings or get_settings()
    exe = settings.resolved_jadx()
    if not exe:
        return None
    try:
        out = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=60, env=jadx_env(settings))
    except (OSError, subprocess.TimeoutExpired):
        return None
    lines = [ln.strip() for ln in (out.stdout or "").splitlines() if ln.strip()]
    return lines[-1] if lines else None


def find_js_bundles(apk_path: str | Path) -> list[JsBundle]:
    """React Native / Cordova style JS bundles shipped in assets/.

    jadx does not touch these, so feature 2 scans them separately; recording them here
    tells the user up front whether the app's API calls may live in JavaScript.
    """
    bundles: list[JsBundle] = []
    try:
        with zipfile.ZipFile(apk_path) as zf:
            for info in zf.infolist():
                name = info.filename
                if not is_asset_path(name) or info.is_dir():
                    continue
                if not (name.endswith(JS_BUNDLE_HINTS) or name.endswith(".js")):
                    continue
                with zf.open(info) as fh:
                    head = fh.read(len(HERMES_MAGIC))
                bundles.append(JsBundle(path=name, size=info.file_size, hermes=head == HERMES_MAGIC))
    except zipfile.BadZipFile:
        return []
    # Large bundles first: the main RN bundle is what matters.
    return sorted(bundles, key=lambda b: b.size, reverse=True)


def build_command(exe: str, apk_path: Path, out_dir: Path, settings: Settings) -> list[str]:
    return [
        exe,
        "--output-dir", str(out_dir),
        "--threads-count", str(settings.jadx_threads),
        "--show-bad-code",       # keep partially decompiled methods: URLs often live there
        "--no-imports",          # fully-qualified names make library detection easier later
        "--log-level", "progress",
        *settings.jadx_extra_args,
        str(apk_path),
    ]


def decompile(
    apk_path: str | Path, out_dir: str | Path, settings: Settings | None = None
) -> DecompileResult:
    settings = settings or get_settings()
    apk_path, out_dir = Path(apk_path), Path(out_dir)
    bundles = find_js_bundles(apk_path)

    exe = settings.resolved_jadx()
    if not exe:
        return DecompileResult(
            ok=False,
            js_bundles=bundles,
            message=f"jadx not found (looked for '{settings.jadx_path}'). Install it or set "
            "APKSCOPE_JADX_PATH.",
        )

    out_dir.mkdir(parents=True, exist_ok=True)
    cmd = build_command(exe, apk_path, out_dir, settings)
    started = time.monotonic()
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=settings.jadx_timeout_seconds, env=jadx_env(settings)
        )
        log = (proc.stdout or "") + (proc.stderr or "")
        returncode = proc.returncode
    except subprocess.TimeoutExpired as exc:
        log = (exc.stdout or b"").decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        returncode = None
    duration = round(time.monotonic() - started, 2)

    sources = out_dir / "sources"
    resources = out_dir / "resources"
    java_files = sum(1 for _ in sources.rglob("*.java")) if sources.is_dir() else 0
    kotlin_meta = (
        sum(1 for _ in resources.rglob("*.kotlin_module")) if resources.is_dir() else 0
    )
    m = _ERRORS_RE.search(log)
    errors = int(m.group(1)) if m else 0

    ok = java_files > 0
    if returncode is None:
        message = f"jadx timed out after {settings.jadx_timeout_seconds}s"
        message += "; partial output kept" if ok else ""
    elif returncode != 0 and ok:
        message = f"jadx finished with {errors or 'some'} errors; output is usable"
    elif returncode != 0:
        message = f"jadx failed with exit code {returncode}"
    else:
        message = None

    return DecompileResult(
        ok=ok,
        output_dir=str(out_dir),
        sources_dir=str(sources) if sources.is_dir() else None,
        resources_dir=str(resources) if resources.is_dir() else None,
        java_files=java_files,
        kotlin_metadata_files=kotlin_meta,
        jadx_errors=errors,
        duration_seconds=duration,
        jadx_version=jadx_version(settings),
        js_bundles=bundles,
        message=message,
        log_tail="\n".join(log.strip().splitlines()[-20:]) or None,
    )
