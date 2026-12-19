"""False-positive control: UI strings, docs hosts, junk hosts, and backend paths built
with template literals (seen on an Expo app bundle)."""

from __future__ import annotations

import zipfile
from pathlib import Path

import pytest

from apkscope.extraction import extract
from apkscope.extraction.api_calls import find_base_urls, find_calls
from apkscope.extraction.secrets import find_secrets
from apkscope.extraction.sources import SourceText, hermes_strings, list_sources
from apkscope.hosts import is_non_production, is_third_party, is_valid_host
from apkscope.inventory import build_inventory
from apkscope.reporting import static_findings
from apkscope.schemas import ApiCall, BaseUrl, ExtractionResult, SourceLocation

HERMES_MP = Path(__file__).parent / "fixtures" / "hermes" / "multiplayer.hbc"
BACKEND = "game-mp.sample-studio.workers.dev"

# --- secrets ---------------------------------------------------------------------------


def _xml(body: str) -> SourceText:
    return SourceText("resource", "resources/res/values/strings.xml", f"<resources>{body}</resources>")


def test_translated_ui_label_is_not_a_secret():
    khmer = "បង្ហាញពាក្យសម្ងាត់"  # "show password"
    src = _xml(f'<string name="password_toggle_content_description">{khmer}</string>')
    assert find_secrets(src) == []


@pytest.mark.parametrize("name", [
    "password_toggle_content_description",
    "mtrl_password_hint_text",
    "abc_secret_label",
    "forgot_password_title",
    "token_error_message",
    "passwordToggleContentDescription",
])
def test_ui_resource_names_are_ignored(name):
    assert find_secrets(_xml(f'<string name="{name}">Zq8xP2mL9vR4tY7wK3nB</string>')) == []


def test_real_resource_key_still_found():
    found = find_secrets(_xml('<string name="backend_api_key">Zq8xP2mL9vR4tY7wK3nB</string>'))
    assert [f.rule for f in found] == ["generic_secret"]


def test_locale_folders_are_not_scanned(tmp_path):
    res = tmp_path / "res"
    for folder in ("values", "values-km", "values-pt-rBR", "values-b+sr+Latn", "values-night"):
        (res / folder).mkdir(parents=True)
        (res / folder / "strings.xml").write_text("<resources/>")
    listing = list_sources(sources_dir=None, resources_dir=tmp_path, apk_path=None)
    assert sorted(r.path for r in listing.refs) == [
        "resources/res/values-night/strings.xml",
        "resources/res/values/strings.xml",
    ]


# --- host classification ---------------------------------------------------------------


@pytest.mark.parametrize("host", ["*", "e", "hostname", "placeholder.base", "phony.example",
                                  "filesystem.local", "api.example.com", "x.test", "", "a..b", "-x.com"])
def test_junk_hosts_rejected(host):
    assert not is_valid_host(host)


@pytest.mark.parametrize("host", [BACKEND, "api.myapp.io", "10.0.2.2", "localhost", "api.myapp.co.uk",
                                  "xn--80ak6aa92e.com", "api.myapp.io:8443"])
def test_real_hosts_accepted(host):
    assert is_valid_host(host)


@pytest.mark.parametrize("host", ["react.dev", "reactnative.dev", "docs.expo.dev", "reactnavigation.org",
                                  "github.com", "raw.githubusercontent.com", "classic-assets.eascdn.net"])
def test_docs_and_library_hosts_are_third_party(host):
    assert is_third_party(host)


def test_app_on_platform_domain_is_not_third_party():
    assert not is_third_party(BACKEND)
    assert not is_third_party("myapp.vercel.app")


@pytest.mark.parametrize("host,expected", [
    ("react.dev", False),  # .dev is a public TLD
    ("docs.expo.dev", False),
    (BACKEND, False),  # workers.dev is just where it is deployed
    ("myapp-staging.workers.dev", True),
    ("api-dev.myapp.io", True),
    ("staging.api.myapp.com", True),
    ("api.myapp.dev", False),
    ("192.168.1.20", True),
])
def test_non_production(host, expected):
    assert is_non_production(host) is expected


# --- inventory and findings ------------------------------------------------------------


def _loc(file="assets/index.android.bundle", line=1):
    return SourceLocation(file=file, line=line, snippet=None)


def test_junk_and_docs_hosts_in_inventory():
    ex = ExtractionResult(
        base_urls=[BaseUrl(url=u, kind="js-baseurl", location=_loc()) for u in (
            "http://*", "https://e", "http://hostname/", "http://placeholder.base", "https://phony.example",
            "http://filesystem.local", "https://reactnative.dev", f"https://{BACKEND}",
        )],
        calls=[
            ApiCall(kind="url-literal", target="https://react.dev/link/invalid-hook-call", location=_loc()),
            ApiCall(kind="url-literal", target="https://docs.expo.dev/versions/latest/", location=_loc()),
            ApiCall(kind="url-literal", target="https://e/x", location=_loc()),
            ApiCall(kind="js-hermes-path", target="/rooms", location=_loc()),
        ],
    )
    endpoints, hosts = build_inventory(ex)
    names = [h.host for h in hosts]
    for junk in ("*", "e", "hostname", "placeholder.base", "phony.example", "filesystem.local"):
        assert junk not in names
    assert names[0] == BACKEND  # the app's own host comes first
    by_name = {h.host: h for h in hosts}
    assert by_name["react.dev"].third_party and by_name["docs.expo.dev"].third_party
    assert not by_name[BACKEND].third_party and not by_name[BACKEND].non_production

    # The relative path joins the backend, never a docs or junk base.
    rooms = [e for e in endpoints if e.path == "/rooms"]
    assert [e.host for e in rooms] == [BACKEND] and rooms[0].likely_api
    assert not any(e.likely_api for e in endpoints if e.host in ("react.dev", "docs.expo.dev"))

    findings = static_findings(None, [], endpoints, hosts)
    assert not [f for f in findings if f.rule_id == "STATIC_NON_PRODUCTION_HOST"]


# --- endpoints built with template literals --------------------------------------------


def test_js_template_literal_fetch_resolves_url_constant():
    text = (HERMES_MP.with_suffix(".js")).read_text()
    src = SourceText("js", "assets/index.android.bundle", text)
    assert f"https://{BACKEND}" in [b.url for b in find_base_urls(src)]
    calls = {(c.kind, c.method, c.target) for c in find_calls(src)}
    assert ("js-fetch", "POST", f"https://{BACKEND}/rooms") in calls
    assert ("js-fetch", "POST", f"https://{BACKEND}/rooms/{{id}}/join") in calls
    assert ("js-fetch", "GET", f"https://{BACKEND}/leaderboard?limit=50") in calls
    assert ("js-websocket", "GET", "{WS_BASE}/rooms/{id}/ws") in calls


def test_minified_name_bound_to_two_urls_is_not_resolved():
    text = 'var t="https://a.myapp.io";fetch(`${t}/x`);var t="https://b.myapp.io";'
    calls = find_calls(SourceText("js", "b.js", text))
    assert any(c.target == "{t}/x" for c in calls)


def test_hermes_route_pieces_found_when_backend_present():
    src = SourceText("hermes", "assets/index.android.bundle", hermes_strings(HERMES_MP.read_bytes()))
    paths = {c.target for c in find_calls(src) if c.kind == "js-hermes-path"}
    assert {"/rooms", "/rooms/{param}", "/health", "/join", "/leaderboard", "/ws"} <= paths


def test_hermes_route_pieces_ignored_without_backend():
    text = "\n".join(["/rooms", "/health", "https://reactnative.dev/docs/network", "/v1/feed"])
    paths = {c.target for c in find_calls(SourceText("hermes", "b", text)) if c.kind == "js-hermes-path"}
    assert paths == {"/v1/feed"}  # only paths that look like API routes on their own


def test_hermes_runtime_and_sample_paths_skipped():
    text = "\n".join([f"https://{BACKEND}", "/status", "/symbolicate", "/assets/logo.png", "/foo/bar",
                      "/__tests__/x", "/LOCATION", "/data/user/0", "/scores"])
    paths = {c.target for c in find_calls(SourceText("hermes", "b", text)) if c.kind == "js-hermes-path"}
    assert paths == {"/scores"}


def test_expo_bundle_end_to_end(tmp_path):
    apk = tmp_path / "app.aab"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("base/assets/index.android.bundle", HERMES_MP.read_bytes())
    ex = extract(sources_dir=None, resources_dir=None, apk_path=apk)
    endpoints, hosts = build_inventory(ex)
    api = [e for e in endpoints if e.likely_api]
    assert {e.path for e in api} >= {"/rooms", "/rooms/{param}", "/leaderboard"}
    assert {e.host for e in api} == {BACKEND}
    assert {h.host: h.third_party for h in hosts}["reactnative.dev"] is True


# --- second Expo sample: newer Hermes, glued strings, config and app-link bases --------

HERMES_V98 = Path(__file__).parent / "fixtures" / "hermes" / "multiplayer-v98.hbc"


def test_hermes_v1_bytecode_string_table():
    from apkscope.extraction.hermes import hermes_strings as table, read_header

    data = HERMES_V98.read_bytes()
    assert read_header(data).version == 98
    strings, method = table(data)
    assert method == "string-table"
    assert "/rooms/" in strings and "/join" in strings  # separate entries, never glued
    assert f"https://{BACKEND}" in strings


def test_hermes_v1_bundle_end_to_end(tmp_path):
    apk = tmp_path / "app.aab"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("base/assets/index.android.bundle", HERMES_V98.read_bytes())
    endpoints, _hosts = build_inventory(extract(sources_dir=None, resources_dir=None, apk_path=apk))
    assert {e.path for e in endpoints if e.likely_api and e.host == BACKEND} >= {"/rooms", "/leaderboard"}


def test_unparseable_hermes_never_glues_paths(tmp_path):
    # Valid magic, broken tables: falls back to printable runs, which glue neighbours.
    data = bytearray(HERMES_V98.read_bytes())
    data[32 + 4 * 5 : 32 + 4 * 6] = (10_000).to_bytes(4, "little")  # absurd string count
    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("assets/index.android.bundle", bytes(data) + b"http://hostname/api/tutor/chat-alert-outline\x00")
    ex = extract(sources_dir=None, resources_dir=None, apk_path=apk)
    assert not [c for c in ex.calls if c.kind == "js-hermes-path"]
    endpoints, hosts = build_inventory(ex)
    assert "hostname" not in {h.host for h in hosts}
    findings = static_findings(None, [], endpoints, hosts)
    assert not [f for f in findings if f.rule_id == "STATIC_CLEARTEXT_ENDPOINT"]


@pytest.mark.parametrize("host", ["dev.to", "docs.swmansion.com", "*unusedirxmlanguage-luanimation-timing-function"])
def test_more_noise_hosts(host):
    assert is_third_party(host) or not is_valid_host(host)


def test_expo_app_config_supplies_base_url(tmp_path):
    apk = tmp_path / "app.aab"
    config = '{"name":"Edu","extra":{"apiUrl":"https://api.edu-sample.in","eas":{"projectId":"x"}},' \
             '"updates":{"url":"https://u.expo.dev/x"}}'
    strings = "\n".join(["/api/tutor/chat", "/api/subjects", "Content-Type"])
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("base/assets/app.config", config)
        zf.writestr("base/assets/index.android.bundle", strings)  # plain JS-ish text
    ex = extract(sources_dir=None, resources_dir=None, apk_path=apk)
    assert "https://api.edu-sample.in" in [b.url for b in ex.base_urls]
    ex.calls.append(ApiCall(kind="js-hermes-path", target="/api/tutor/chat", location=_loc()))
    endpoints, _ = build_inventory(ex)
    chat = [e for e in endpoints if e.path == "/api/tutor/chat"]
    assert chat and chat[0].host == "api.edu-sample.in"


def test_verified_app_link_host_is_last_resort_base():
    call = ApiCall(kind="js-hermes-path", target="/api/tutor/chat", location=_loc())
    endpoints, hosts = build_inventory(ExtractionResult(calls=[call]), app_link_hosts=["edu.learnsite.in"])
    assert [(e.host, e.path, e.base_url_inferred) for e in endpoints] == [("edu.learnsite.in", "/api/tutor/chat", True)]

    # A backend URL in the code wins over the app-link host.
    ex = ExtractionResult(calls=[call], base_urls=[BaseUrl(url="https://api.learnsite.in", kind="js-baseurl", location=_loc())])
    endpoints, _ = build_inventory(ex, app_link_hosts=["edu.learnsite.in"])
    assert [e.host for e in endpoints] == ["api.learnsite.in"]
