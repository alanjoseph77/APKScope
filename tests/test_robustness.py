"""Large inputs, progress, limits and recovery: scans must finish (or fail) instead of hanging."""

from __future__ import annotations

import logging
import random
import string
import time
import zipfile

import pytest

from apkscope.extraction import Progress, extract
from apkscope.extraction.api_calls import find_calls
from apkscope.extraction.secrets import find_secrets_with_values
from apkscope.extraction.sources import SourceText, list_sources
from apkscope.extraction.textutil import LineIndex


def _minified(size: int, seed: int = 1) -> str:
    """A one-line bundle shaped like Metro output: long identifier runs, few quotes."""
    rng = random.Random(seed)
    parts = []
    n = 0
    while n < size:
        word = "".join(rng.choices(string.ascii_letters + "_", k=rng.randint(3, 40)))
        sep = rng.choice([".", ",", "(", ")", "{", "}", ";", "=", ":", "&&", "||", "!", "?"])
        parts.append(word + sep)
        n += len(word) + len(sep)
    # A few long letter runs: the input that made the old regexes go quadratic.
    parts.insert(len(parts) // 2, "secret" + "a" * 50_000)
    parts.insert(len(parts) // 3, "apikey" + "b" * 50_000 + "=")
    return "".join(parts)


def test_minified_bundle_scans_quickly():
    text = _minified(2 * 1024 * 1024)
    src = SourceText("js", "assets/index.android.bundle", text)
    t0 = time.monotonic()
    find_secrets_with_values(src)
    find_calls(src, {})
    took = time.monotonic() - t0
    # Took ~50 s before the regexes were bounded; well under a few seconds now.
    assert took < 10, f"scanning a 2 MB minified bundle took {took:.1f}s"


def test_snippet_from_huge_line_is_short():
    text = "x" * 3_000_000 + 'fetch("https://api.example.com/v1/users")' + "y" * 3_000_000
    idx = LineIndex(text)
    loc = idx.location("a.js", text.index("fetch"))
    assert loc.line == 1
    assert "fetch(" in loc.snippet
    assert len(loc.snippet) < 1000


def test_secrets_still_found_after_bounding():
    src = SourceText("java", "A.java", 'String apiKey = "Zq8xP2mL9vR4tY7wK3nB6cF1";\n')
    assert find_secrets_with_values(src)


@pytest.fixture
def tree(tmp_path):
    src = tmp_path / "sources" / "com" / "app"
    src.mkdir(parents=True)
    for i in range(12):
        (src / f"Api{i}.java").write_text(
            f'interface Api{i} {{ @GET("/v1/items/{i}") Call<Object> get(); }}\n'
        )
    (src / "Huge.java").write_text("// generated\n" + "int x;\n" * 200_000)  # ~1.4 MB
    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("assets/index.android.bundle", 'fetch("https://api.example.com/v2/orders");')
    return tmp_path, apk


def test_large_files_skipped_and_counted(tree):
    root, apk = tree
    listing = list_sources(sources_dir=root / "sources", resources_dir=None, apk_path=apk, max_file_bytes=1024 * 1024)
    assert listing.skipped_large == ["sources/com/app/Huge.java"]
    assert len(listing.refs) == 13  # 12 Java files + 1 bundle

    ex = extract(sources_dir=root / "sources", resources_dir=None, apk_path=apk, max_file_bytes=1024 * 1024)
    assert ex.skipped_large == ["sources/com/app/Huge.java"]
    assert ex.files_scanned == 13
    assert not ex.truncated
    assert any(c.target.endswith("/v2/orders") for c in ex.calls)


def test_bundle_size_limit(tree):
    root, apk = tree
    ex = extract(sources_dir=None, resources_dir=None, apk_path=apk, max_bundle_bytes=10)
    assert ex.skipped_large == ["assets/index.android.bundle"]
    assert ex.files_scanned == 0


def test_progress_reports_done_of_total(tree):
    root, apk = tree
    events: list[Progress] = []
    extract(sources_dir=root / "sources", resources_dir=None, apk_path=apk, on_progress=events.append)
    stages = [e.stage for e in events]
    assert stages[0] == "listing"
    assert "constants" in stages and "scanning" in stages
    scanning = [e for e in events if e.stage == "scanning"]
    assert all(e.total == 14 for e in scanning)
    assert [e.done for e in scanning] == sorted(e.done for e in scanning)
    assert scanning[-1].done == scanning[-1].total
    assert any(e.current and e.current.endswith(".java") for e in scanning)


def test_time_limit_keeps_partial_results(tree, monkeypatch):
    root, apk = tree
    clock = iter(range(0, 10_000, 1))  # every call to monotonic() advances one second
    monkeypatch.setattr("apkscope.extraction.time.monotonic", lambda: float(next(clock)))
    ex = extract(sources_dir=root / "sources", resources_dir=None, apk_path=apk, timeout_seconds=20)
    assert ex.truncated
    assert 0 < ex.files_scanned < 14


def test_extraction_logs_stages(tree, caplog):
    root, apk = tree
    with caplog.at_level(logging.INFO, logger="apkscope"):
        extract(sources_dir=root / "sources", resources_dir=None, apk_path=apk)
    text = caplog.text
    assert "files to scan" in text
    assert "constants from" in text
    assert "extraction: done" in text


# --- pipeline: progress column, failure status, startup recovery ------------------


def _scan(isolated_settings):
    import io

    from apkscope.pipeline import create_scan

    from .conftest import fake_apk_bytes

    return create_scan(io.BytesIO(fake_apk_bytes()), "app.apk")


@pytest.fixture
def fake_manifest(monkeypatch):
    from apkscope.analysis.manifest import analyze_manifest_xml

    from .conftest import manifest

    monkeypatch.setattr("apkscope.pipeline.analyze_apk", lambda _p: analyze_manifest_xml(manifest("<application/>")))


def test_extraction_crash_marks_scan_failed(isolated_settings, fake_manifest, monkeypatch):
    from apkscope.pipeline import run_scan

    def boom(**_kw):
        raise RuntimeError("bad bundle")

    monkeypatch.setattr("apkscope.pipeline.extract", boom)
    scan = _scan(isolated_settings)
    detail = run_scan(scan.id, do_decompile=False)
    assert detail.status.value == "failed"
    assert "bad bundle" in detail.error
    assert detail.progress is None


def test_progress_written_during_extraction(isolated_settings, fake_manifest, monkeypatch):
    from apkscope import pipeline

    seen = []
    real_extract = pipeline.extract

    def spy(**kw):
        def on_progress(p):
            kw_cb(p)
            seen.append(pipeline.get_scan_detail(scan.id).progress)

        kw_cb = kw["on_progress"]
        kw["on_progress"] = on_progress
        return real_extract(**kw)

    monkeypatch.setattr(pipeline, "PROGRESS_INTERVAL_SECONDS", 0)
    monkeypatch.setattr(pipeline, "extract", spy)
    scan = _scan(isolated_settings)
    detail = pipeline.run_scan(scan.id, do_decompile=False)
    assert detail.status.value == "done"
    assert detail.progress is None  # cleared when finished
    stored = [p for p in seen if p is not None and p.stage == "scanning"]
    assert stored and stored[-1].total == 1 and stored[-1].done == 1
    assert detail.extraction_stats["files_skipped_large"] == 0
    assert detail.extraction_stats["truncated"] is False


def test_startup_marks_interrupted_scans_failed(isolated_settings):
    from fastapi.testclient import TestClient

    from apkscope.api.app import create_app
    from apkscope.db import session_scope
    from apkscope.models import CheckRun, Scan

    scan = _scan(isolated_settings)
    with session_scope() as s:
        row = s.get(Scan, scan.id)
        row.status = "extracting"
        row.progress = {"stage": "scanning", "done": 10, "total": 7458}
        s.add(CheckRun(scan_id=scan.id, status="running", checks=["cors"], hosts=["api.example.com"]))

    with TestClient(create_app()) as c:
        body = c.get(f"/api/scans/{scan.id}").json()
    assert body["status"] == "failed"
    assert body["error"].startswith("Interrupted")
    assert body["progress"] is None
    with session_scope() as s:
        assert s.query(CheckRun).one().status == "failed"


def test_api_exposes_progress(isolated_settings):
    from fastapi.testclient import TestClient

    from apkscope.api.app import create_app
    from apkscope.db import session_scope
    from apkscope.models import Scan

    with TestClient(create_app()) as c:
        scan = _scan(isolated_settings)
        with session_scope() as s:
            row = s.get(Scan, scan.id)
            row.status = "extracting"
            row.progress = {"stage": "scanning", "done": 120, "total": 7458, "current": "sources/a/B.java"}
        body = c.get(f"/api/scans/{scan.id}").json()
    assert body["progress"]["done"] == 120
    assert body["progress"]["total"] == 7458
    assert body["progress"]["current"] == "sources/a/B.java"
