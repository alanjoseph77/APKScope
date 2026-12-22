"""Proof of host ownership before active checks."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from apkscope.checks import NotVerifiedError, verify


def test_token_is_stable_per_install_and_host(isolated_settings):
    assert verify.token_for("api.myapp.io") == verify.token_for("API.myapp.io:443".split(":")[0])
    assert verify.token_for("api.myapp.io") != verify.token_for("other.myapp.io")
    assert (isolated_settings.data_dir / "verification.key").is_file()


def test_dns_record_on_host_or_parent(isolated_settings):
    c = verify.challenge("api.dev.myapp.io")
    assert c.dns_names[0] == "_apkscope.api.dev.myapp.io"
    for record_on in ("_apkscope.api.dev.myapp.io", "_apkscope.myapp.io", "api.dev.myapp.io"):
        r = verify.verify("api.dev.myapp.io", txt_lookup=lambda n, at=record_on: [c.dns_value] if n == at else [],
                          http_get=lambda u: (404, ""))
        assert r.ok and r.method == "dns", record_on


def test_wrong_or_missing_proof_fails(isolated_settings):
    r = verify.verify("api.myapp.io", txt_lookup=lambda n: ["apkscope-verify=nope"], http_get=lambda u: (404, ""))
    assert not r.ok and "_apkscope.api.myapp.io" in r.detail


def test_well_known_file(isolated_settings):
    c = verify.challenge("api.myapp.io")
    seen = []

    def get(url):
        seen.append(url)
        return 200, c.token + "\n"

    r = verify.verify("api.myapp.io", txt_lookup=lambda n: [], http_get=get)
    assert r.ok and r.method == "http"
    assert seen == ["https://api.myapp.io/.well-known/apkscope-verify.txt"]


@pytest.mark.parametrize("host", ["localhost", "127.0.0.1", "10.0.2.2", "192.168.1.20"])
def test_private_hosts_need_no_proof(host, isolated_settings):
    assert verify.verify(host, txt_lookup=lambda n: [], http_get=lambda u: (0, "")).method == "private-network"


def _scan_with_host(isolated_settings, name):
    from apkscope.db import session_scope
    from apkscope.models import Host, Scan

    with session_scope() as s:
        scan = Scan(filename="a.apk", sha256="0" * 64, size=1, apk_path="/x.apk", status="done")
        s.add(scan)
        s.flush()
        host = Host(scan_id=scan.id, host=name, schemes=["https"], endpoint_count=1)
        s.add(host)
        s.flush()
        return scan.id, host.id


def test_confirm_requires_proof_then_remembers_it(isolated_settings, monkeypatch):
    from apkscope.checks.service import set_host_confirmation

    scan_id, host_id = _scan_with_host(isolated_settings, "api.myapp.io")
    with pytest.raises(NotVerifiedError) as err:
        set_host_confirmation(scan_id, host_id, True)
    assert err.value.challenge.host == "api.myapp.io"

    token = verify.token_for("api.myapp.io")
    monkeypatch.setattr(verify, "default_txt_lookup", lambda n: [verify.TXT_PREFIX + token] if n == "_apkscope.api.myapp.io" else [])
    host = set_host_confirmation(scan_id, host_id, True)
    assert host.confirmed and host.verification == "dns"

    # Remembered: a later scan of the same host does not need DNS again.
    monkeypatch.setattr(verify, "default_txt_lookup", lambda n: [])
    scan2, host2 = _scan_with_host(isolated_settings, "api.myapp.io")
    assert set_host_confirmation(scan2, host2, True).confirmed


def test_api_returns_challenge_when_unverified(isolated_settings):
    from apkscope.api.app import create_app

    scan_id, host_id = _scan_with_host(isolated_settings, "api.myapp.io")
    with TestClient(create_app()) as c:
        info = c.get(f"/api/scans/{scan_id}/hosts/{host_id}/verification").json()
        assert info["dns_value"].startswith("apkscope-verify=") and info["exempt"] is False
        r = c.post(f"/api/scans/{scan_id}/hosts/{host_id}/confirm", json={"confirmed": True, "authorised": True})
        assert r.status_code == 403
        assert r.json()["detail"]["challenge"]["file_url"].endswith("/.well-known/apkscope-verify.txt")


def test_cli_confirm_prints_instructions(isolated_settings):
    from typer.testing import CliRunner

    from apkscope.cli import app

    scan_id, _ = _scan_with_host(isolated_settings, "api.myapp.io")
    r = CliRunner().invoke(app, ["confirm", str(scan_id), "api.myapp.io", "--i-am-authorised"])
    assert r.exit_code == 3
    assert "_apkscope.api.myapp.io" in r.output and "apkscope-verify=" in r.output
