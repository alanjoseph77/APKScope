"""Embedded HTML/JS in Hermes strings, body-implies-POST, app-owned repos, library stats."""

from __future__ import annotations

import zipfile
from pathlib import Path

from apkscope.extraction import extract
from apkscope.extraction.api_calls import find_calls, js_url_constants
from apkscope.extraction.sources import SourceText
from apkscope.hosts import app_name_tokens, is_app_owned_url
from apkscope.inventory import build_inventory

FIX = Path(__file__).parent / "fixtures" / "hermes"
MP = "highland-mp.sample-garage.workers.dev"


def _bundle(tmp_path, name):
    apk = tmp_path / "app.aab"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("base/assets/index.android.bundle", (FIX / name).read_bytes())
    return extract(sources_dir=None, resources_dir=None, apk_path=apk)


def test_backend_set_in_embedded_html(tmp_path):
    ex = _bundle(tmp_path, "webview-game.hbc")
    assert f"https://{MP}" in [b.url for b in ex.base_urls]
    names = app_name_tokens("com.highlandtrails.offroad", "Highland Trails Offroad")
    endpoints, hosts = build_inventory(ex, app_names=names)
    api = {(e.method, e.scheme, e.host, e.path) for e in endpoints if e.likely_api}
    assert ("GET", "https", MP, "/rooms") in api
    assert ("POST", "https", MP, "/rooms") in api
    assert ("GET", "wss", MP, "/room/{room}/ws") in api  # MP.replace(/^http/, "ws") + ...

    # The developer's own sound files on GitHub are surfaced, not hidden as third-party.
    raw = {h.host: h for h in hosts}["raw.githubusercontent.com"]
    assert raw.app_owned and not raw.third_party
    assert any(e.app_owned for e in endpoints if e.host == "raw.githubusercontent.com")


def test_window_default_and_alias_constants():
    text = 'window.__API_URL=window.__API_URL||"https://api.myapp.io";var A=window.__API_URL;'
    consts = js_url_constants(text)
    assert consts["window.__API_URL"] == consts["__API_URL"] == consts["A"] == "https://api.myapp.io"


def test_embedded_code_only_from_long_strings_with_code():
    text = "\n".join(["/rooms", "fetch", "https://api.myapp.io", "plain words about fetch and things"])
    calls = find_calls(SourceText("hermes", "b", text))
    assert not [c for c in calls if c.kind in ("js-fetch", "js-embedded-path")]


def test_json_body_without_literal_method_is_post(tmp_path):
    ex = _bundle(tmp_path, "chat-body.hbc")
    endpoints, _ = build_inventory(ex)
    chat = [e for e in endpoints if e.path == "/api/tutor/chat"]
    assert [e.method for e in chat] == ["POST"]


def test_app_owned_url_matching():
    names = app_name_tokens("com.highlandtrails.offroad", "Highland Trails Offroad")
    assert "highlandtrails" in names and "com" not in names
    assert is_app_owned_url("raw.githubusercontent.com", "/someone/Highland-Trails-Offroad/main/sounds", names)
    assert is_app_owned_url("highlandtrails.github.io", "/", names)
    assert not is_app_owned_url("github.com", "/expo/expo/blob/main/README.md", names)
    assert not is_app_owned_url("api.highlandtrails.com", "/x", names)  # not code hosting
    assert not is_app_owned_url("github.com", "/facebook/react-native", app_name_tokens("com.x.app", "React Native App"))


def test_library_code_is_counted(tmp_path):
    src = tmp_path / "sources"
    for rel in ("androidx/core/A.java", "androidx/core/B.java", "kotlin/C.java", "com/myapp/Api.java"):
        (src / rel).parent.mkdir(parents=True, exist_ok=True)
        (src / rel).write_text("class X {}")
    ex = extract(sources_dir=src, resources_dir=None, apk_path=None)
    assert ex.java_files_total == 4
    assert ex.java_files_library == {"androidx/core": 2, "kotlin": 1}
    assert ex.files_scanned == 1


def test_screen_route_on_other_host_is_app_route():
    from apkscope.schemas import ApiCall, ExtractionResult, SourceLocation

    loc = SourceLocation(file="assets/index.android.bundle", line=1, snippet=None)
    ex = ExtractionResult(calls=[
        ApiCall(kind="js-hermes-path", target="https://edu.learnsite.in/api/search", location=loc),
        ApiCall(kind="js-hermes-path", target="https://learnsite.in/search", location=loc),
    ])
    endpoints, _ = build_inventory(ex)
    search = next(e for e in endpoints if e.path == "/search")
    assert search.app_route and not search.likely_api
