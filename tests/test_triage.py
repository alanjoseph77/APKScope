"""Finding triage, scan summaries (risk score) and comparing scans."""

from apkscope.analysis.manifest import analyze_manifest_xml

from .conftest import manifest
from .test_api import client, upload  # noqa: F401 - fixture


def _finding(client, scan_id, rule):  # noqa: F811
    return next(f for f in client.get(f"/api/scans/{scan_id}/findings").json() if f["rule_id"] == rule)


def test_summary_has_counts_and_risk(client):  # noqa: F811
    scan_id = upload(client).json()["id"]
    row = client.get("/api/scans").json()[0]
    assert row["id"] == scan_id
    assert row["severity_counts"]["high"] >= 1  # debuggable
    assert 0 < row["risk_score"] <= 100
    detail = client.get(f"/api/scans/{scan_id}").json()
    assert detail["risk_score"] == row["risk_score"]


def test_triage_false_positive_lowers_risk_and_survives_rerun(client):  # noqa: F811
    scan_id = upload(client).json()["id"]
    f = _finding(client, scan_id, "MANIFEST_DEBUGGABLE")
    assert f["triage"] == "open" and len(f["key"]) == 16
    before = client.get(f"/api/scans/{scan_id}").json()["risk_score"]

    r = client.put(f"/api/scans/{scan_id}/findings/{f['key']}/triage", json={"status": "false_positive", "note": "debug build only"})
    assert r.status_code == 200, r.text
    assert r.json()["triage"] == "false_positive"
    assert client.get(f"/api/scans/{scan_id}").json()["risk_score"] < before

    client.post(f"/api/scans/{scan_id}/rerun?decompile=false")
    again = _finding(client, scan_id, "MANIFEST_DEBUGGABLE")
    assert again["triage"] == "false_positive" and again["triage_note"] == "debug build only"

    report = client.get(f"/api/scans/{scan_id}/report.json").json()
    assert any(x["triage"] == "false_positive" for x in report["findings"])
    assert client.get(f"/api/scans/{scan_id}/report.pdf").status_code == 200

    # verdicts carry over to a new scan of the same app
    other = upload(client).json()["id"]
    assert _finding(client, other, "MANIFEST_DEBUGGABLE")["triage"] == "false_positive"

    # and can be reopened
    client.put(f"/api/scans/{scan_id}/findings/{f['key']}/triage", json={"status": "open"})
    assert _finding(client, other, "MANIFEST_DEBUGGABLE")["triage"] == "open"


def test_triage_rejects_bad_status_and_unknown_key(client):  # noqa: F811
    scan_id = upload(client).json()["id"]
    key = _finding(client, scan_id, "MANIFEST_DEBUGGABLE")["key"]
    assert client.put(f"/api/scans/{scan_id}/findings/{key}/triage", json={"status": "maybe"}).status_code == 422
    assert client.put(f"/api/scans/{scan_id}/findings/nope/triage", json={"status": "fixed"}).status_code == 404


def test_compare_two_versions(client, monkeypatch):  # noqa: F811
    old = upload(client).json()["id"]
    monkeypatch.setattr(
        "apkscope.pipeline.analyze_apk",
        lambda _path: analyze_manifest_xml(
            manifest('<uses-permission android:name="android.permission.CAMERA"/><application/>')
        ),
    )
    new = upload(client).json()["id"]
    diff = client.get(f"/api/scans/{new}/compare/{old}").json()
    assert diff["base_id"] == old and diff["head_id"] == new
    assert "android.permission.CAMERA" in diff["permissions_added"]
    assert any(f["rule_id"] == "MANIFEST_DEBUGGABLE" for f in diff["findings_resolved"])
    assert client.get(f"/api/scans/{new}/compare/999").status_code == 404
