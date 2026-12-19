"""Collect the text that API extraction runs over.

Three places can hold API details:
- jadx Java sources (Retrofit, OkHttp, Volley, constants)
- decoded resources (strings.xml, raw JSON/properties config files)
- JavaScript bundles in assets/ (React Native, Cordova, Capacitor), read straight from
  the APK because jadx does not touch them. Hermes bytecode is not decompiled; its
  string table is parsed instead (see hermes.py), which still exposes URLs, paths and keys.
"""

from __future__ import annotations

import logging
import re
import zipfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from apkscope.analysis.aab import is_asset_path
from apkscope.extraction.hermes import hermes_strings as _hermes_strings
from apkscope.extraction.hermes import is_hermes

log = logging.getLogger("apkscope.extraction")

MAX_FILE_BYTES = 2 * 1024 * 1024
"""jadx Java files and resources above this are skipped (generated tables, not API code)."""
MAX_BUNDLE_BYTES = 64 * 1024 * 1024
"""JS/Hermes bundles are scanned up to this size; they are minified but hold the API calls."""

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

# Config shipped in assets/: Expo's app.config / app.manifest (expo.extra, updates URL),
# Capacitor/Cordova config, and plain JSON / properties / env files.
_ASSET_CONFIG = re.compile(
    r"(?:^|/)(?:app\.config|app\.manifest|[^/]+\.(?:json|properties|env|ya?ml|plist))$", re.IGNORECASE
)
_MODULE_PREFIX = re.compile(r"^[^/]+/(?=res/|manifest/)")
# res/values-<language>[-r<REGION>][-...]/ and res/values-b+<bcp47>/: translations only.
_LOCALE_VALUES = re.compile(r"^res/values-(?:[a-z]{2,3}(?:-r[A-Z]{2})?|b\+[\w+]+)(?:-[\w]+)*/")


@dataclass(frozen=True)
class SourceText:
    kind: str  # java | resource | js | hermes | hermes-raw (glued printable runs)
    path: str  # relative path shown to the user
    text: str
    code: object | None = field(default=None, compare=False, repr=False)
    """For Hermes: a HermesCode map (which strings each function uses), when decodable."""


@dataclass(frozen=True)
class SourceRef:
    """A file to scan, listed up front so progress can show done / total."""

    kind: str  # java | resource | bundle | config
    path: str  # relative path shown to the user
    size: int
    file: Path | None = None  # on disk (jadx output)
    zip_name: str | None = None  # inside the APK/AAB (JS and Hermes bundles)


@dataclass
class SourceListing:
    refs: list[SourceRef] = field(default_factory=list)
    skipped_large: list[str] = field(default_factory=list)
    java_total: int = 0
    skipped_library: dict[str, int] = field(default_factory=dict)
    """Java files left out because they are in a known library package, by package."""


def _size(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return -1


def list_sources(
    *,
    sources_dir: Path | None,
    resources_dir: Path | None,
    apk_path: Path | None,
    skip_packages: tuple[str, ...] = DEFAULT_SKIP_PACKAGES,
    max_file_bytes: int = MAX_FILE_BYTES,
    max_bundle_bytes: int = MAX_BUNDLE_BYTES,
) -> SourceListing:
    """Every file extraction will read, plus the ones skipped for being too large."""
    out = SourceListing()

    def add(ref: SourceRef, limit: int) -> None:
        if ref.size < 0:
            return
        if ref.size > limit:
            out.skipped_large.append(ref.path)
        else:
            out.refs.append(ref)

    if sources_dir and sources_dir.is_dir():
        for path in sorted(sources_dir.rglob("*.java")):
            rel = path.relative_to(sources_dir).as_posix()
            out.java_total += 1
            if rel.startswith(skip_packages):
                top = "/".join(rel.split("/")[:2]) if rel.count("/") >= 2 else rel.split("/")[0]
                out.skipped_library[top] = out.skipped_library.get(top, 0) + 1
            else:
                add(SourceRef("java", f"sources/{rel}", _size(path), file=path), max_file_bytes)
    if resources_dir and resources_dir.is_dir():
        for path in sorted(resources_dir.rglob("*")):
            if not path.name.endswith(RESOURCE_SUFFIXES) or not path.is_file():
                continue
            rel = path.relative_to(resources_dir).as_posix()
            # App Bundles put each module's files under <module>/ (base/res/..., base/manifest/...).
            check = _MODULE_PREFIX.sub("", rel)
            if check.startswith(RESOURCE_SKIP_DIRS) or check in ("AndroidManifest.xml", "manifest/AndroidManifest.xml"):
                continue
            if check.startswith("res/values") and not check.endswith("strings.xml"):
                continue
            if _LOCALE_VALUES.match(check):
                continue  # translations (values-km, values-pt-rBR, values-b+sr+Latn) repeat values/
            add(SourceRef("resource", f"resources/{rel}", _size(path), file=path), max_file_bytes)
    if apk_path and apk_path.is_file():
        try:
            with zipfile.ZipFile(apk_path) as zf:
                for info in zf.infolist():
                    name = info.filename
                    if info.is_dir() or not is_asset_path(name):
                        continue
                    if name.endswith((".bundle", ".jsbundle", ".js")):
                        add(SourceRef("bundle", name, info.file_size, zip_name=name), max_bundle_bytes)
                    elif _ASSET_CONFIG.search(name):
                        add(SourceRef("config", name, info.file_size, zip_name=name), max_file_bytes)
        except (OSError, zipfile.BadZipFile):
            pass
    return out


def hermes_strings(data: bytes) -> str:
    """Strings from Hermes bytecode, one per line (newlines inside a string are escaped
    so that line numbers map to string-table indexes)."""
    return _hermes_text(data)[0]


def _hermes_text(data: bytes) -> tuple[str, str]:
    strings, method = _hermes_strings(data)
    return "\n".join(x.replace("\\", "\\\\").replace("\n", "\\n") for x in strings), method


def load(ref: SourceRef, apk_path: Path | None = None, zf: zipfile.ZipFile | None = None) -> SourceText | None:
    """Read one listed file. Returns None if it can no longer be read."""
    try:
        if ref.file is not None:
            return SourceText(ref.kind, ref.path, ref.file.read_text(encoding="utf-8", errors="replace"))
        if zf is None:
            if apk_path is None:
                return None
            with zipfile.ZipFile(apk_path) as own:
                data = own.read(ref.zip_name)
        else:
            data = zf.read(ref.zip_name)
    except (OSError, KeyError, zipfile.BadZipFile):
        return None
    if ref.kind == "config":
        return SourceText("resource", ref.path, data.decode("utf-8", errors="replace"))
    if is_hermes(data):
        text, method = _hermes_text(data)
        if method != "string-table":
            # Printable runs glue neighbouring strings together ("http://hostname/api/x"
            # + "chat-alert-outline..."), so this text only feeds URL literals and secrets.
            log.warning("%s: Hermes string table could not be parsed; falling back to a printable-text scan", ref.path)
            return SourceText("hermes-raw", ref.path, text)
        from apkscope.extraction.hermes_code import build_code_map

        return SourceText("hermes", ref.path, text, code=build_code_map(data))
    return SourceText("js", ref.path, data.decode("utf-8", errors="replace"))


def iter_sources(
    *,
    sources_dir: Path | None,
    resources_dir: Path | None,
    apk_path: Path | None,
    skip_packages: tuple[str, ...] = DEFAULT_SKIP_PACKAGES,
) -> Iterator[SourceText]:
    listing = list_sources(
        sources_dir=sources_dir, resources_dir=resources_dir, apk_path=apk_path, skip_packages=skip_packages
    )
    for ref in listing.refs:
        src = load(ref, apk_path)
        if src is not None:
            yield src
