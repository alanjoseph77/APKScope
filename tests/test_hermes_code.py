"""Per-function string map from Hermes bytecode: HTTP methods, base pairing, app routes."""

from __future__ import annotations

import zipfile
from pathlib import Path

import pytest

from apkscope.extraction import extract
from apkscope.extraction.api_calls import find_calls
from apkscope.extraction.hermes import read_strings
from apkscope.extraction.hermes_code import build_code_map
from apkscope.extraction.sources import SourceText, hermes_strings
from apkscope.hosts import is_non_production
from apkscope.inventory import build_hosts, build_inventory

FIX = Path(__file__).parent / "fixtures" / "hermes"
MP = "https://game-mp.sample-studio.workers.dev"


def _calls(name: str):
    data = (FIX / name).read_bytes()
    src = SourceText("hermes", "assets/index.android.bundle", hermes_strings(data), code=build_code_map(data))
    return {c.target: c.method for c in find_calls(src) if c.kind == "js-hermes-path"}


@pytest.mark.parametrize("name", ["multiplayer.hbc", "multiplayer-v98.hbc"])
def test_code_map_groups_strings_by_function(name):
    data = (FIX / name).read_bytes()
    strings = read_strings(data)
    code = build_code_map(data)
    assert code is not None
    by_func = [{strings[i] for i in ids if i < len(strings)} for ids in code.strings_by_func]
    create_room = next(s for s in by_func if "/rooms" in s and "/join" not in s)
    assert {"POST", "method", "fetch"} <= create_room  # POST sits in a literal buffer in v98
    assert all(p == -1 or 0 <= p < len(code.parent) for p in code.parent)


def test_unknown_bytecode_version_has_no_code_map():
    data = bytearray((FIX / "multiplayer.hbc").read_bytes())
    data[8:12] = (90).to_bytes(4, "little")
    assert build_code_map(bytes(data)) is None


def test_corrupt_bytecode_has_no_code_map():
    data = bytearray((FIX / "multiplayer.hbc").read_bytes())
    code_start = len(data) // 2
    data[code_start : code_start + 64] = b"\xff" * 64  # invalid opcodes
    assert build_code_map(bytes(data)) is None


@pytest.mark.parametrize("name", ["multiplayer.hbc", "multiplayer-v98.hbc"])
def test_methods_and_bases_from_bytecode(name):
    calls = _calls(name)
    assert calls[f"{MP}/rooms"] == "POST"
    assert calls[f"{MP}/join"] == "POST"
    assert calls[f"{MP}/health"] == "GET"  # fetch() without options
    assert calls[f"{MP}/leaderboard"] == "GET"
    assert calls[f"{MP}/ws"] is None  # WebSocket, no HTTP method


def test_axios_style_client_method():
    assert _calls("app.hbc")["/v3/feed"] == "GET"  # api.get("/v3/feed")


def _learning(tmp_path, name, **kw):
    apk = tmp_path / "app.aab"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("base/assets/index.android.bundle", (FIX / name).read_bytes())
    return build_inventory(extract(sources_dir=None, resources_dir=None, apk_path=apk), **kw)


@pytest.mark.parametrize("name", ["learning.hbc", "learning-v98.hbc"])
def test_learning_app(tmp_path, name):
    endpoints, hosts = _learning(
        tmp_path, name, app_link_hosts=["edu.learnsite.in"], app_link_paths=["/experiments", "/subjects"]
    )
    rows = {(e.method, e.path): e for e in endpoints}
    assert ("POST", "/api/tutor/chat") in rows
    assert ("GET", "/api/experiments") in rows and ("GET", "/api/search") in rows

    # Junk and module paths are gone; screens are app routes, not API.
    paths = {e.path for e in endpoints}
    assert "/." not in paths and not any("expo-router" in p for p in paths)
    for screen in ("/experiments", "/search"):
        ep = rows[("UNKNOWN", screen)]
        assert ep.app_route and not ep.likely_api

    # Two base URLs in one module: the verified app-link host wins, and it is flagged.
    api = [e for e in endpoints if e.likely_api]
    assert {e.host for e in api} == {"edu.learnsite.in"}
    chat = rows[("POST", "/api/tutor/chat")]
    assert chat.base_url_inferred
    assert chat.base_url_candidates == ["https://edu.learnsite.in", "https://learnsite.in/"]
    assert {h.host: h.endpoint_count for h in hosts}["edu.learnsite.in"] == len(endpoints)


def test_base_guess_without_app_links_is_flagged(tmp_path):
    endpoints, _ = _learning(tmp_path, "learning.hbc")
    api = [e for e in endpoints if e.likely_api]
    assert api and all(e.base_url_inferred and len(e.base_url_candidates) == 2 for e in api)


def test_third_party_host_is_never_non_prod():
    assert is_non_production("dev.to") is True  # the name alone looks like "dev"
    from apkscope.schemas import EndpointOut, AuthStyle

    ep = EndpointOut(scheme="https", host="dev.to", path="/x", method="UNKNOWN", auth_style=AuthStyle.none)
    (host,) = build_hosts([ep], [])
    assert host.third_party and not host.non_production
