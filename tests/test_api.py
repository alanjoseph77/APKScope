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
