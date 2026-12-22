"""apkscope setup: installing jadx and a Java runtime into the data directory."""

from __future__ import annotations

import io
import os
import tarfile
import zipfile

import pytest

pytestmark = pytest.mark.usefixtures("isolated_settings")
from typer.testing import CliRunner

from apkscope import tooling
from apkscope.cli import app
from apkscope.config import get_settings


def _zip(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, body in files.items():
            zf.writestr(name, body)
    return buf.getvalue()


def _tgz(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, body in files.items():
            data = body.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o755
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


JAVA = "java.exe" if os.name == "nt" else "java"
JADX_ZIP = {"bin/jadx": "#!/bin/sh\necho 1.5.7\n", "bin/jadx.bat": "@echo 1.5.7\n", "lib/jadx.jar": ""}


def test_install_jadx_and_resolve(tmp_path):
    s = get_settings()
    s.jadx_path = "definitely-not-on-path-jadx"
    assert tooling.bundled_jadx(s) is None
    exe = tooling.install_jadx(s, download=lambda url: _zip(JADX_ZIP))
    assert exe.is_file() and exe.parent.parent == tooling.tools_dir(s) / "jadx"
    if os.name != "nt":
        assert os.access(exe, os.X_OK)
    assert s.resolved_jadx() == str(exe)


def test_install_jadx_rejects_path_traversal():
    s = get_settings()
    with pytest.raises(ValueError, match="unsafe"):
        tooling.install_jadx(s, download=lambda url: _zip({"../../evil.sh": "x"}))


def test_install_java_from_tarball(monkeypatch):
    s = get_settings()
    monkeypatch.setattr(tooling, "adoptium_platform", lambda: ("linux", "x64", "tar.gz"))
    urls = []

    def fake(url):
        urls.append(url)
        return _tgz({f"jdk-17.0.13+11-jre/bin/{JAVA}": "#!/bin/sh\n", "jdk-17.0.13+11-jre/release": ""})

    home = tooling.install_java(s, download=fake)
    assert home.name == "jdk-17.0.13+11-jre"
    assert "/17/ga/linux/x64/jre/" in urls[0]
    assert tooling.bundled_java_home(s) == home


def test_jadx_env_uses_bundled_java_when_system_has_none(monkeypatch):
    s = get_settings()
    monkeypatch.setattr(tooling, "adoptium_platform", lambda: ("linux", "x64", "tar.gz"))
    tooling.install_java(s, download=lambda url: _tgz({f"jre/bin/{JAVA}": "#!/bin/sh\n"}))
    monkeypatch.setattr(tooling, "find_java", lambda settings=None: (None, None))
    env = tooling.jadx_env(s)
    assert env and env["JAVA_HOME"].endswith("jre")
    assert env["PATH"].startswith(env["JAVA_HOME"])


def test_jadx_env_inherits_when_system_java_is_fine(monkeypatch):
    monkeypatch.setattr(tooling, "find_java", lambda settings=None: ("/usr/bin/java", 21))
    assert tooling.jadx_env(get_settings()) is None


@pytest.mark.parametrize(
    "output, major",
    [
        ('openjdk version "17.0.9" 2023-10-17', 17),
        ('java version "1.8.0_392"', 8),
        ('openjdk version "21" 2023-09-19', 21),
        ("nonsense", None),
    ],
)
def test_java_version_parsing(monkeypatch, output, major):
    class P:
        stdout = ""
        stderr = output

    monkeypatch.setattr(tooling.subprocess, "run", lambda *a, **k: P())
    assert tooling.java_version("java") == major


def test_setup_command_installs_missing_tools(monkeypatch):
    calls = []
    monkeypatch.setattr(tooling, "find_java", lambda settings=None: (None, None))
    monkeypatch.setattr(tooling, "install_java", lambda s: calls.append("java") or tooling.tools_dir(s))
    monkeypatch.setattr(tooling, "install_jadx", lambda s: calls.append("jadx") or tooling.tools_dir(s))
    monkeypatch.setenv("APKSCOPE_JADX_PATH", "definitely-not-on-path-jadx")
    get_settings.cache_clear()
    result = CliRunner().invoke(app, ["setup"])
    assert result.exit_code == 0, result.output
    assert calls == ["java", "jadx"]
    assert "Setup complete" in result.output


def test_setup_reports_download_failure(monkeypatch):
    monkeypatch.setattr(tooling, "find_java", lambda settings=None: ("/usr/bin/java", 17))

    def boom(s):
        raise OSError("network down")

    monkeypatch.setattr(tooling, "install_jadx", boom)
    monkeypatch.setenv("APKSCOPE_JADX_PATH", "definitely-not-on-path-jadx")
    get_settings.cache_clear()
    result = CliRunner().invoke(app, ["setup"])
    assert result.exit_code == 1
    assert "network down" in result.output


def test_endpoint_category_and_confidence():
    from apkscope.schemas import AuthStyle, EndpointOut

    def ep(**kw):
        base = dict(scheme="https", auth_style=AuthStyle.none, method="UNKNOWN", sources=["url-literal"], likely_api=False)
        return EndpointOut(**{**base, **kw})

    assert ep(host="docs.expo.dev", path="/guides/linking").category == "docs"
    assert ep(host="cdn.example.org", path="/img/loading.jpg").category == "asset"
    retro = ep(host="api.shop.io", path="/v1/users", method="GET", sources=["retrofit"], likely_api=True)
    assert (retro.category, retro.confidence) == ("api", "high")
    guess = ep(host="api.shop.io", path="/v1/x", method="GET", sources=["js-hermes-path"], likely_api=True,
               base_url_inferred=True, base_url_candidates=["https://a.io", "https://b.io"])
    assert guess.confidence == "low"
    assert ep(host="shop.io", path="/products", app_route=True).category == "route"
