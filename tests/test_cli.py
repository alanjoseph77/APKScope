import json

from typer.testing import CliRunner

from apkscope.analysis.manifest import analyze_manifest_xml
from apkscope.cli import app

from .conftest import fake_apk_bytes, manifest

runner = CliRunner()


def test_version():
    r = runner.invoke(app, ["--version"])
    assert r.exit_code == 0 and r.stdout.strip() == "0.1.0"


def test_scan_json(tmp_path, isolated_settings, monkeypatch):
    monkeypatch.setattr("apkscope.pipeline.analyze_apk", lambda _p: analyze_manifest_xml(manifest("<application/>")))
    apk = tmp_path / "x.apk"
    apk.write_bytes(fake_apk_bytes())
    out = tmp_path / "out.json"
    r = runner.invoke(app, ["scan", str(apk), "--no-decompile", "--json", "-o", str(out)])
    assert r.exit_code == 0, r.output
    data = json.loads(r.stdout)
    assert data["manifest"]["package"] == "com.example.app"
    assert json.loads(out.read_text()) == data


def test_scan_tables(tmp_path, isolated_settings, monkeypatch):
    monkeypatch.setattr("apkscope.pipeline.analyze_apk", lambda _p: analyze_manifest_xml(manifest("<application/>")))
    apk = tmp_path / "x.apk"
    apk.write_bytes(fake_apk_bytes())
    r = runner.invoke(app, ["scan", str(apk), "--no-decompile"])
    assert r.exit_code == 0, r.output
    assert "com.example.app" in r.output
    assert "MANIFEST_ALLOW_BACKUP" in r.output


def test_scan_rejects_non_apk(tmp_path, isolated_settings):
    bad = tmp_path / "x.apk"
    bad.write_text("nope")
    r = runner.invoke(app, ["scan", str(bad)])
    assert r.exit_code == 2
