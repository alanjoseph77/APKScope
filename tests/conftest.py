from __future__ import annotations

import io
import shutil
import zipfile
from pathlib import Path

import pytest
from lxml import etree

FIXTURES = Path(__file__).parent / "fixtures"
SAMPLE_APKS = sorted((FIXTURES / "apks").glob("*.apk"))

ANDROID_NS = "http://schemas.android.com/apk/res/android"


def manifest(body: str, *, package: str = "com.example.app", target: int | None = 34, min_sdk: int = 24) -> etree._Element:
    """Build a decoded-manifest element like androguard returns."""
    sdk = f'<uses-sdk android:minSdkVersion="{min_sdk}"' + (
        f' android:targetSdkVersion="{target}"/>' if target is not None else "/>"
    )
    xml = f'<manifest xmlns:android="{ANDROID_NS}" package="{package}" android:versionCode="7" android:versionName="1.2.3">{sdk}{body}</manifest>'
    return etree.fromstring(xml.encode())


def fake_apk_bytes() -> bytes:
    """A ZIP that passes the upload check. androguard is mocked where this is used."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00")
        zf.writestr("classes.dex", b"dex\n035\x00")
        zf.writestr("assets/index.android.bundle", bytes.fromhex("c61fbc03c103191f") + b"\x00" * 64)
    return buf.getvalue()


@pytest.fixture
def isolated_settings(tmp_path, monkeypatch):
    """Point APKScope at a temp data dir and a fresh SQLite DB."""
    from apkscope import config, db

    monkeypatch.setenv("APKSCOPE_DATA_DIR", str(tmp_path / "data"))
    config.get_settings.cache_clear()
    db.get_engine.cache_clear()
    settings = config.get_settings()
    settings.ensure_dirs()
    db.init_db()
    yield settings
    config.get_settings.cache_clear()
    db.get_engine.cache_clear()


@pytest.fixture
def sample_apk() -> Path:
    if not SAMPLE_APKS:
        pytest.skip("no sample APK in tests/fixtures/apks (run scripts/fetch_sample_apks.sh)")
    return SAMPLE_APKS[0]


@pytest.fixture
def jadx_available():
    if not shutil.which("jadx"):
        pytest.skip("jadx CLI not on PATH")


# Secret-shaped test values are assembled at runtime so the repository itself contains
# nothing that secret scanners (or GitHub push protection) would flag.
FAKE_SECRETS = {
    "__AWS_KEY__": "AKIA" + "Q3EGRZ7T4XWJ5NVB",
    "__STRIPE_KEY__": "sk_" + "live_" + "51HxQ2bLkdfj20dKdlsQ0aZ9x",
    "__SLACK_HOOK__": "https://hooks.slack" + ".com/services/T0A1B2C3D/B0E1F2G3H/" + "aB3dE5fG7hJ9kL1mN3pQ5rS7",
    "__GOOGLE_KEY__": "AIza" + "SyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY",
}


@pytest.fixture
def code_tree(tmp_path):
    """A fake jadx output dir + APK built from tests/fixtures/code."""
    src = FIXTURES / "code"

    def render(name: str) -> str:
        text = (src / name).read_text()
        for k, v in FAKE_SECRETS.items():
            text = text.replace(k, v)
        return text

    out = tmp_path / "jadx"
    pkg = out / "sources" / "com" / "example" / "app" / "net"
    pkg.mkdir(parents=True)
    for name in ("ApiService.java", "NetworkModule.java"):
        (pkg / name).write_text(render(name))
    # Library code must be skipped.
    lib = out / "sources" / "okhttp3"
    lib.mkdir(parents=True)
    (lib / "OkHttpClient.java").write_text('class OkHttpClient { String u = "https://square.github.io/okhttp/"; }')
    values = out / "resources" / "res" / "values"
    values.mkdir(parents=True)
    (values / "strings.xml").write_text(render("strings.xml"))

    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00")
        zf.writestr("assets/index.android.bundle", render("index.android.bundle"))
    return {"sources": out / "sources", "resources": out / "resources", "apk": apk}


@pytest.fixture(autouse=True)
def no_network_verification(monkeypatch):
    """Ownership checks never touch DNS or HTTP in tests; nothing verifies by default."""
    monkeypatch.setattr("apkscope.checks.verify.default_txt_lookup", lambda name: [])
    monkeypatch.setattr("apkscope.checks.verify.default_http_get", lambda url: (404, ""))


@pytest.fixture
def owned_hosts(monkeypatch):
    """Make every host pass the ownership check, as if its DNS TXT record were in place."""
    from apkscope.checks import verify

    def lookup(name):
        host = name.removeprefix("_apkscope.")
        return [verify.TXT_PREFIX + verify.token_for(host)]

    monkeypatch.setattr("apkscope.checks.verify.default_txt_lookup", lookup)
