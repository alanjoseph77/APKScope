"""Feature 2: pull server API details and hardcoded secrets out of the app."""

from __future__ import annotations

import logging
import time
import zipfile
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path

from apkscope.extraction.api_calls import find_base_urls, find_calls, find_global_auth, java_constants
from apkscope.extraction.secrets import find_secrets_with_values, redact
from apkscope.extraction.sources import (
    DEFAULT_SKIP_PACKAGES,
    MAX_BUNDLE_BYTES,
    MAX_FILE_BYTES,
    list_sources,
    load,
)
from apkscope.schemas import ExtractionResult

log = logging.getLogger("apkscope.extraction")

SLOW_FILE_SECONDS = 5.0
LOG_EVERY_FILES = 500


@dataclass
class Progress:
    stage: str  # listing | constants | scanning
    done: int
    total: int
    current: str | None = None


ProgressFn = Callable[[Progress], None]


def extract(
    *,
    sources_dir: Path | None,
    resources_dir: Path | None,
    apk_path: Path | None,
    skip_packages: tuple[str, ...] = DEFAULT_SKIP_PACKAGES,
    max_file_bytes: int = MAX_FILE_BYTES,
    max_bundle_bytes: int = MAX_BUNDLE_BYTES,
    timeout_seconds: float | None = None,
    on_progress: ProgressFn | None = None,
) -> ExtractionResult:
    """Scan decompiled sources, resources and JS bundles.

    Files over the size limits are skipped and listed in ``skipped_large``. When
    ``timeout_seconds`` runs out the scan stops, keeps what it found so far and sets
    ``truncated``. ``on_progress`` is called for every file; throttle in the callback.
    """
    started = time.monotonic()
    deadline = started + timeout_seconds if timeout_seconds else None

    def report(stage: str, done: int, total: int, current: str | None = None) -> None:
        if on_progress is not None:
            on_progress(Progress(stage, done, total, current))

    report("listing", 0, 0)
    listing = list_sources(
        sources_dir=sources_dir, resources_dir=resources_dir, apk_path=apk_path, skip_packages=skip_packages,
        max_file_bytes=max_file_bytes, max_bundle_bytes=max_bundle_bytes,
    )
    refs = listing.refs
    java = [r for r in refs if r.kind == "java"]
    log.info(
        "extraction: %d files to scan (%d of %d Java files, %d resources, %d bundles); "
        "%d Java files skipped as library code, %d files skipped as too large",
        len(refs), len(java), listing.java_total, sum(r.kind == "resource" for r in refs),
        sum(r.kind == "bundle" for r in refs), sum(listing.skipped_library.values()), len(listing.skipped_large),
    )
    for path in listing.skipped_large[:20]:
        log.info("extraction: skipped large file %s", path)

    result = ExtractionResult(
        skipped_large=listing.skipped_large,
        java_files_total=listing.java_total,
        java_files_library=dict(sorted(listing.skipped_library.items(), key=lambda kv: -kv[1])),
    )

    def out_of_time() -> bool:
        if deadline is not None and time.monotonic() > deadline:
            result.truncated = True
            return True
        return False

    with ExitStack() as stack:
        zf = None
        if apk_path and any(r.zip_name for r in refs):
            try:
                zf = stack.enter_context(zipfile.ZipFile(apk_path))
            except (OSError, zipfile.BadZipFile):
                zf = None

        # Pass 1: URL/path constants, so `ApiConfig.BASE_URL + "/users"` resolves in other files.
        constants: dict[str, str] = {}
        for i, ref in enumerate(java):
            if out_of_time():
                break
            report("constants", i, len(java), ref.path)
            src = load(ref, apk_path, zf)
            if src is not None:
                for name, value in java_constants(src.text).items():
                    constants.setdefault(name, value)
        log.info("extraction: %d constants from %d Java files (%.1fs)", len(constants), len(java), time.monotonic() - started)

        # Pass 2: everything else.
        seen_secrets: set[tuple[str, str]] = set()
        for i, ref in enumerate(refs):
            if out_of_time():
                break
            report("scanning", i, len(refs), ref.path)
            t0 = time.monotonic()
            src = load(ref, apk_path, zf)
            if src is None:
                continue
            _scan_one(src, constants, result, seen_secrets)
            result.files_scanned += 1
            took = time.monotonic() - t0
            if took > SLOW_FILE_SECONDS:
                log.warning("extraction: %s took %.1fs (%d bytes)", ref.path, took, ref.size)
            if (i + 1) % LOG_EVERY_FILES == 0:
                log.info("extraction: scanned %d/%d files, %d calls, %d secrets", i + 1, len(refs), len(result.calls), len(result.secrets))

    if result.truncated:
        log.warning(
            "extraction: time limit of %ss reached after %d/%d files; keeping partial results",
            timeout_seconds, result.files_scanned, len(refs),
        )
    report("scanning", len(refs) if not result.truncated else result.files_scanned, len(refs))
    log.info(
        "extraction: done in %.1fs, %d files, %d calls, %d base URLs, %d secrets",
        time.monotonic() - started, result.files_scanned, len(result.calls), len(result.base_urls), len(result.secrets),
    )
    return result


def _scan_one(src, constants: dict[str, str], result: ExtractionResult, seen_secrets: set[tuple[str, str]]) -> None:
    found = find_secrets_with_values(src)
    values = sorted({v for _, v in found}, key=len, reverse=True)
    for b in find_base_urls(src):
        b.location.snippet = _scrub(b.location.snippet, values)
        result.base_urls.append(b)
    for call in find_calls(src, constants):
        if any(v in call.target for v in values):
            continue  # the "URL" is itself a secret (e.g. a Slack webhook); reported below
        call.location.snippet = _scrub(call.location.snippet, values)
        result.calls.append(call)
    for hint in find_global_auth(src):
        if hint not in result.global_auth_hints:
            result.global_auth_hints.append(hint)
    for secret, _value in found:
        key = (secret.fingerprint, secret.location.file)
        if key not in seen_secrets:
            seen_secrets.add(key)
            result.secrets.append(secret)


def _scrub(snippet: str | None, values: list[str]) -> str | None:
    if not snippet:
        return snippet
    for v in values:
        if v in snippet:
            snippet = snippet.replace(v, redact(v))
    return snippet
