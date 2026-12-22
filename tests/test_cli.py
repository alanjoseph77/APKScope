import json

from typer.testing import CliRunner

from apkscope.analysis.manifest import analyze_manifest_xml
from apkscope.cli import app

from .conftest import fake_apk_bytes, manifest

runner = CliRunner()


def test_version():
    r = runner.invoke(app, ["--version"])
    from apkscope import __version__

    assert r.exit_code == 0 and r.stdout.strip() == __version__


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


def test_check_requires_confirmed_host(tmp_path, isolated_settings, monkeypatch, code_tree, owned_hosts):
    from apkscope.schemas import DecompileResult

    monkeypatch.setattr("apkscope.pipeline.analyze_apk", lambda _p: analyze_manifest_xml(manifest("<application/>")))
    monkeypatch.setattr(
        "apkscope.pipeline.decompile",
        lambda apk, out, s: DecompileResult(ok=True, sources_dir=str(code_tree["sources"]), resources_dir=str(code_tree["resources"])),
    )
    r = runner.invoke(app, ["scan", str(code_tree["apk"]), "--json"])
    scan_id = json.loads(r.stdout)["id"]

    r = runner.invoke(app, ["hosts", str(scan_id)])
    assert "api.example-shop.io" in r.output

    r = runner.invoke(app, ["check", str(scan_id), "-H", "api.example-shop.io", "--yes"])
    assert r.exit_code == 3 and "confirm" in r.output

    r = runner.invoke(app, ["confirm", str(scan_id), "api.example-shop.io"])
    assert r.exit_code == 2
    r = runner.invoke(app, ["confirm", str(scan_id), "api.example-shop.io", "--i-am-authorised"])
    assert r.exit_code == 0 and "confirmed" in r.output


def test_report_command(tmp_path, isolated_settings, monkeypatch):
    monkeypatch.setattr("apkscope.pipeline.analyze_apk", lambda _p: analyze_manifest_xml(manifest('<application android:debuggable="true"/>')))
    apk = tmp_path / "x.apk"
    apk.write_bytes(fake_apk_bytes())
    pdf = tmp_path / "scan.pdf"
    r = runner.invoke(app, ["scan", str(apk), "--no-decompile", "--pdf", str(pdf)])
    assert r.exit_code == 0, r.output
    assert pdf.read_bytes().startswith(b"%PDF")
    out = tmp_path / "r.json"
    r = runner.invoke(app, ["report", "1", "-f", "json", "-o", str(out)])
    assert r.exit_code == 0, r.output
    assert json.loads(out.read_text())["findings"][0]["rule_id"] == "MANIFEST_DEBUGGABLE"
    assert runner.invoke(app, ["report", "1", "-f", "xml"]).exit_code == 2
