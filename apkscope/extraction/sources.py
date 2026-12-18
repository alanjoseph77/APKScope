"""Collect the text that API extraction runs over.

Three places can hold API details:
- jadx Java sources (Retrofit, OkHttp, Volley, constants)
- decoded resources (strings.xml, raw JSON/properties config files)
- JavaScript bundles in assets/ (React Native, Cordova, Capacitor), read straight from
  the APK because jadx does not touch them. Hermes bytecode is not decompiled; its
  string table is pulled out instead, which still exposes URLs and keys.
"""

from __future__ import annotations

import re
import zipfile
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from apkscope.analysis.decompiler import HERMES_MAGIC

MAX_FILE_BYTES = 4 * 1024 * 1024
MAX_BUNDLE_BYTES = 64 * 1024 * 1024

# Third-party code that is full of URLs which are not the app's backend.
DEFAULT_SKIP_PACKAGES = (
    "android/", "androidx/", "kotlin/", "kotlinx/", "java/", "javax/",
    "com/google/android/", "com/google/firebase/", "com/google/common/", "com/google/gson/",
    "com/google/protobuf/", "com/google/crypto/", "com/google/errorprone/",
    "okhttp3/", "okio/", "retrofit2/", "com/squareup/", "com/android/volley/",
    "com/facebook/", "io/reactivex/", "rx/", "org/apache/", "org/json/", "org/intellij/",
    "org/jetbrains/", "org/bouncycastle/", "org/slf4j/", "com/fasterxml/",
    "io/sentry/", "com/crashlytics/", "io/grpc/", "dagger/", "javax/inject/",
    "com/bumptech/glide/", "coil/", "io/ktor/", "org/chromium/", "com/airbnb/lottie/",
)

RESOURCE_SUFFIXES = (".xml", ".json", ".properties", ".txt", ".yaml", ".yml", ".conf", ".cfg", ".plist")
RESOURCE_SKIP_DIRS = ("res/drawable", "res/mipmap", "res/anim", "res/animator", "res/font", "res/color", "res/layout", "res/menu", "res/navigation")

_HERMES_STRING = re.compile(rb"[\x20-\x7e]{6,}")


@dataclass(frozen=True)
class SourceText:
    kind: str  # java | resource | js | hermes
    path: str  # relative path shown to the user
    text: str


def _read(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def iter_java(sources_dir: Path, skip_packages: tuple[str, ...] = DEFAULT_SKIP_PACKAGES) -> Iterator[SourceText]:
    for path in sorted(sources_dir.rglob("*.java")):
        rel = path.relative_to(sources_dir).as_posix()
        if rel.startswith(skip_packages):
            continue
        text = _read(path)
        if text is not None:
            yield SourceText("java", f"sources/{rel}", text)


def iter_resources(resources_dir: Path) -> Iterator[SourceText]:
    for path in sorted(resources_dir.rglob("*")):
        if not path.is_file() or not path.name.endswith(RESOURCE_SUFFIXES):
            continue
        rel = path.relative_to(resources_dir).as_posix()
        if rel.startswith(RESOURCE_SKIP_DIRS) or rel == "AndroidManifest.xml":
            continue
        if rel.startswith("res/values") and not rel.endswith("strings.xml"):
            continue
        text = _read(path)
        if text is not None:
            yield SourceText("resource", f"resources/{rel}", text)


def hermes_strings(data: bytes) -> str:
    """Printable strings from Hermes bytecode, one per line."""
    return "\n".join(m.group().decode("ascii") for m in _HERMES_STRING.finditer(data))


def iter_js_bundles(apk_path: Path) -> Iterator[SourceText]:
    try:
        zf = zipfile.ZipFile(apk_path)
    except (OSError, zipfile.BadZipFile):
        return
    with zf:
        for info in zf.infolist():
            name = info.filename
            if info.is_dir() or not name.startswith("assets/"):
                continue
            if not name.endswith((".bundle", ".jsbundle", ".js")) or info.file_size > MAX_BUNDLE_BYTES:
                continue
            data = zf.read(info)
            if data.startswith(HERMES_MAGIC):
                yield SourceText("hermes", name, hermes_strings(data))
            else:
                yield SourceText("js", name, data.decode("utf-8", errors="replace"))


def iter_sources(
    *,
    sources_dir: Path | None,
    resources_dir: Path | None,
    apk_path: Path | None,
    skip_packages: tuple[str, ...] = DEFAULT_SKIP_PACKAGES,
) -> Iterator[SourceText]:
    if sources_dir and sources_dir.is_dir():
        yield from iter_java(sources_dir, skip_packages)
    if resources_dir and resources_dir.is_dir():
        yield from iter_resources(resources_dir)
    if apk_path and apk_path.is_file():
        yield from iter_js_bundles(apk_path)
