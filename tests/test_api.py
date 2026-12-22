import pytest
from fastapi.testclient import TestClient

from apkscope.analysis.manifest import ManifestError, analyze_manifest_xml

from .conftest import fake_apk_bytes, manifest


@pytest.fixture
def client(isolated_settings, monkeypatch):
    # androguard can't read the fake APK, so feed the pipeline a hand-made manifest.
    monkeypatch.setattr(
        "apkscope.pipeline.analyze_apk",
        lambda _path: analyze_manifest_xml(manifest('<application android:debuggable="true"/>')),
    )
    from apkscope.api.app import create_app

    with TestClient(create_app()) as c:
        yield c


def upload(client, data=None, decompile="false"):
    return client.post(
        f"/api/scans?decompile={decompile}",
        files={"file": ("my app.apk", data if data is not None else fake_apk_bytes(), "application/vnd.android.package-archive")},
    )


def test_health(client):
    body = client.get("/api/health").json()
    assert body["status"] == "ok"
    assert "jadx" in body


def test_upload_and_fetch(client):
    r = upload(client)
    assert r.status_code == 202, r.text
    scan_id = r.json()["id"]
    # TestClient runs background tasks before returning, so the scan is finished.
    detail = client.get(f"/api/scans/{scan_id}").json()
    assert detail["status"] == "done"
    assert detail["filename"] == "my app.apk"
    assert detail["package"] == "com.example.app"
    assert detail["decompile"] is None
    assert any(i["id"] == "MANIFEST_DEBUGGABLE" for i in detail["manifest"]["issues"])

    m = client.get(f"/api/scans/{scan_id}/manifest").json()
    assert m["debuggable"] is True
    assert [s["id"] for s in client.get("/api/scans").json()] == [scan_id]


def test_upload_with_decompile_without_jadx(client, monkeypatch, isolated_settings):
    monkeypatch.setattr(isolated_settings, "jadx_path", "definitely-not-jadx-xyz")
    scan_id = upload(client, decompile="true").json()["id"]
    detail = client.get(f"/api/scans/{scan_id}").json()
    assert detail["status"] == "done"  # manifest results are still useful
    assert detail["decompile"]["ok"] is False
    assert detail["decompile"]["js_bundles"][0]["hermes"] is True


def test_rejects_non_apk(client):
    r = upload(client, data=b"hello")
    assert r.status_code == 400
    assert "ZIP" in r.json()["detail"]


def test_failed_manifest_marks_scan_failed(client, monkeypatch):
    def boom(_path):
        raise ManifestError("not a valid APK")

    monkeypatch.setattr("apkscope.pipeline.analyze_apk", boom)
    scan_id = upload(client).json()["id"]
    detail = client.get(f"/api/scans/{scan_id}").json()
    assert detail["status"] == "failed"
    assert detail["error"] == "not a valid APK"
    assert client.get(f"/api/scans/{scan_id}/manifest").status_code == 409


def test_delete_and_404(client, isolated_settings):
    scan_id = upload(client).json()["id"]
    assert client.delete(f"/api/scans/{scan_id}").status_code == 204
    assert client.get(f"/api/scans/{scan_id}").status_code == 404
    assert client.delete(f"/api/scans/{scan_id}").status_code == 404
    assert not list(isolated_settings.uploads_dir.glob("*.apk"))


@pytest.fixture
def code_client(isolated_settings, monkeypatch, code_tree):
    """Pipeline run where 'jadx' output is the code fixture tree."""
    from apkscope.schemas import DecompileResult

    monkeypatch.setattr(
        "apkscope.pipeline.analyze_apk",
        lambda _path: analyze_manifest_xml(manifest("<application/>")),
    )
    monkeypatch.setattr(
        "apkscope.pipeline.decompile",
        lambda apk, out, settings: DecompileResult(
            ok=True, sources_dir=str(code_tree["sources"]), resources_dir=str(code_tree["resources"]), java_files=2
        ),
    )
    from apkscope.api.app import create_app

    with TestClient(create_app()) as c:
        yield c


def test_inventory_endpoints(code_client, code_tree):
    r = code_client.post("/api/scans?decompile=true", files={"file": ("a.apk", code_tree["apk"].read_bytes())})
    scan_id = r.json()["id"]
    detail = code_client.get(f"/api/scans/{scan_id}").json()
    assert detail["status"] == "done", detail["error"]
    assert detail["extraction_stats"]["secrets"] >= 5

    eps = code_client.get(f"/api/scans/{scan_id}/endpoints").json()
    assert any(e["method"] == "GET" and e["path"] == "/v1/users/{id}" for e in eps)
    only_post = code_client.get(f"/api/scans/{scan_id}/endpoints?method=post").json()
    assert only_post and all(e["method"] == "POST" for e in only_post)
    api_key = code_client.get(f"/api/scans/{scan_id}/endpoints?auth=api_key").json()
    assert all(e["auth_style"] == "api_key" for e in api_key)
    assert code_client.get(f"/api/scans/{scan_id}/endpoints?source=volley").json()
    assert code_client.get(f"/api/scans/{scan_id}/endpoints?q=staging").json()
    links = code_client.get(f"/api/scans/{scan_id}/endpoints?likely_api=false").json()
    assert [e["host"] for e in links] == ["help.example-shop.io"]

    hosts = code_client.get(f"/api/scans/{scan_id}/hosts").json()
    assert hosts[0]["host"] == "api.example-shop.io" and hosts[0]["confirmed"] is False
    secrets = code_client.get(f"/api/scans/{scan_id}/secrets").json()
    assert {s["rule"] for s in secrets} >= {"aws_access_key", "stripe_secret"}

    assert code_client.get("/api/scans/999/endpoints").status_code == 404
    # Delete cascades
    assert code_client.delete(f"/api/scans/{scan_id}").status_code == 204


def test_active_checks_flow(code_client, code_tree, monkeypatch, owned_hosts):
    import functools

    import httpx

    from apkscope.checks import service

    requests = []

    def fake_api(request):
        requests.append(request)
        return httpx.Response(200, json={"ok": True}, headers={"strict-transport-security": "max-age=1"})

    monkeypatch.setattr(
        "apkscope.api.routes.checks.execute_run",
        functools.partial(service.execute_run, transport=httpx.MockTransport(fake_api)),
    )
    scan_id = code_client.post("/api/scans", files={"file": ("a.apk", code_tree["apk"].read_bytes())}).json()["id"]
    host = next(h for h in code_client.get(f"/api/scans/{scan_id}/hosts").json() if h["host"] == "api.example-shop.io")
    body = {"host_ids": [host["id"]], "delay_ms": 0, "burst_size": 5, "checks": ["missing_auth", "rate_limit"]}

    # Nothing runs against an unconfirmed host.
    r = code_client.post(f"/api/scans/{scan_id}/checks", json=body)
    assert r.status_code == 403
    assert requests == []

    # Confirming requires an explicit authorisation statement.
    assert code_client.post(f"/api/scans/{scan_id}/hosts/{host['id']}/confirm", json={"confirmed": True}).status_code == 400
    r = code_client.post(f"/api/scans/{scan_id}/hosts/{host['id']}/confirm", json={"confirmed": True, "authorised": True})
    assert r.json()["confirmed"] is True

    r = code_client.post(f"/api/scans/{scan_id}/checks", json={**body, "auth_header": "Authorization: Bearer secret-test-token"})
    assert r.status_code == 202, r.text
    run = code_client.get(f"/api/scans/{scan_id}/checks/{r.json()['id']}").json()
    assert run["status"] == "done", run
    assert run["requests_sent"] == len(requests) > 0
    assert {req.url.host for req in requests} == {"api.example-shop.io"}
    assert run["findings"] >= 2  # answers without auth + no rate limiting

    # The auth header is used but never stored.
    import sqlite3

    from apkscope.config import get_settings

    con = sqlite3.connect(get_settings().data_dir / "apkscope.db")
    dump = "\n".join(con.iterdump())
    assert "secret-test-token" not in dump

    # Confirmation survives a re-run of extraction.
    code_client.post(f"/api/scans/{scan_id}/rerun")
    again = next(h for h in code_client.get(f"/api/scans/{scan_id}/hosts").json() if h["host"] == "api.example-shop.io")
    assert again["confirmed"] is True


def test_findings_and_reports(code_client, code_tree):
    scan_id = code_client.post("/api/scans", files={"file": ("a.apk", code_tree["apk"].read_bytes())}).json()["id"]
    findings = code_client.get(f"/api/scans/{scan_id}/findings").json()
    assert findings and findings[0]["severity"] == "critical"
    assert all(f["source"] == "static" for f in findings)
    api8 = code_client.get(f"/api/scans/{scan_id}/findings?owasp=API8:2023").json()
    assert api8 and all(f["owasp"] == "API8:2023" for f in api8)
    assert code_client.get(f"/api/scans/{scan_id}/findings?severity=critical").json()

    # Rerunning does not duplicate static findings.
    code_client.post(f"/api/scans/{scan_id}/rerun")
    assert len(code_client.get(f"/api/scans/{scan_id}/findings").json()) == len(findings)

    r = code_client.get(f"/api/scans/{scan_id}/report.json")
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"]
    body = r.json()
    assert body["tool"] == "APKScope" and len(body["findings"]) == len(findings)
    assert body["endpoints"] and body["hosts"]

    r = code_client.get(f"/api/scans/{scan_id}/report.pdf")
    assert r.status_code == 200 and r.content.startswith(b"%PDF")
    assert r.headers["content-type"] == "application/pdf"
    assert code_client.get("/api/scans/999/report.pdf").status_code == 404


def test_dashboard_is_served_when_built(isolated_settings, monkeypatch, tmp_path):
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text("<div id=root></div>")
    (dist / "assets" / "app.js").write_text("console.log(1)")
    monkeypatch.setattr(isolated_settings, "frontend_dir", dist)
    from apkscope.api.app import create_app

    with TestClient(create_app()) as c:
        assert c.get("/").text == "<div id=root></div>"
        assert c.get("/scans/3/findings").text == "<div id=root></div>"  # client-side route
        assert c.get("/assets/app.js").text == "console.log(1)"
        assert c.get("/api/nope").status_code == 404
        assert c.get("/../pyproject.toml").text == "<div id=root></div>"
        assert c.get("/api/health").json()["status"] == "ok"


def test_upload_aab(isolated_settings, tmp_path):
    """End to end with a real (synthetic) bundle: no androguard mock needed."""
    from apkscope.api.app import create_app

    from .aab_builder import build_aab, encode_xml

    a = 'xmlns:android="http://schemas.android.com/apk/res/android"'
    data = build_aab({
        "base/manifest/AndroidManifest.xml": encode_xml(
            f'<manifest {a} package="com.example.bundle"><uses-sdk android:targetSdkVersion="34"/><application/></manifest>'
        ),
        "base/dex/classes.dex": b"dex\n035\x00",
    })
    with TestClient(create_app()) as c:
        r = c.post("/api/scans?decompile=false", files={"file": ("app.aab", data)})
        assert r.status_code == 202
        detail = c.get(f"/api/scans/{r.json()['id']}").json()
        assert detail["status"] == "done", detail["error"]
        assert detail["format"] == "aab"
        assert detail["package"] == "com.example.bundle"
