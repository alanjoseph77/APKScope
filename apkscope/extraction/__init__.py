"""Feature 2: pull server API details and hardcoded secrets out of the app."""

from __future__ import annotations

from pathlib import Path

from apkscope.extraction.api_calls import find_base_urls, find_calls, find_global_auth, java_constants
from apkscope.extraction.secrets import find_secrets_with_values, redact
from apkscope.extraction.sources import DEFAULT_SKIP_PACKAGES, iter_sources
from apkscope.schemas import ExtractionResult


def extract(
    *,
    sources_dir: Path | None,
    resources_dir: Path | None,
    apk_path: Path | None,
    skip_packages: tuple[str, ...] = DEFAULT_SKIP_PACKAGES,
) -> ExtractionResult:
    def sources():
        return iter_sources(
            sources_dir=sources_dir, resources_dir=resources_dir, apk_path=apk_path, skip_packages=skip_packages
        )

    # Pass 1: URL/path constants, so `ApiConfig.BASE_URL + "/users"` resolves in other files.
    constants: dict[str, str] = {}
    for src in sources():
        if src.kind == "java":
            for name, value in java_constants(src.text).items():
                constants.setdefault(name, value)

    # Pass 2: everything else.
    result = ExtractionResult()
    seen_secrets: set[tuple[str, str]] = set()
    for src in sources():
        result.files_scanned += 1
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
    return result


def _scrub(snippet: str | None, values: list[str]) -> str | None:
    if not snippet:
        return snippet
    for v in values:
        if v in snippet:
            snippet = snippet.replace(v, redact(v))
    return snippet
