"""Android App Bundle (.aab) support."""

import io
import zipfile

import pytest

from apkscope.analysis.aab import decode_proto_xml, fields, is_aab
from apkscope.analysis.manifest import ManifestError, analyze_apk
from apkscope.extraction import extract
from apkscope.storage import store_apk

from .aab_builder import build_aab, encode_xml
from .conftest import FIXTURES, SAMPLE_APKS

A = 'xmlns:android="http://schemas.android.com/apk/res/android"'
BASE_MANIFEST = (
    f'<manifest {A} package="com.example.expo" android:versionCode="12" android:versionName="2.0">'
    '<uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34"/>'
    '<uses-permission android:name="android.permission.CAMERA"/>'
    '<uses-permission android:name="android.permission.INTERNET"/>'
    '<application android:networkSecurityConfig="@xml/network_security_config" android:allowBackup="false" android:debuggable="true">'
    '<activity android:name=".MainActivity" android:exported="true"><intent-filter>'
    '<action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.LAUNCHER"/>'
    "</intent-filter></activity></application></manifest>"
)
FEATURE_MANIFEST = (
    f'<manifest {A} package="com.example.expo" split="camera"><application>'
    '<service android:name="com.example.expo.camera.UploadService" android:exported="true"/>'
    "</application></manifest>"
)
NSC = '<network-security-config><base-config cleartextTrafficPermitted="true"/></network-security-config>'


def _dex(apk_name: str) -> bytes:
    path = FIXTURES / "apks" / apk_name
    if not path.exists():
        return b"dex\n035\x00"
    return zipfile.ZipFile(path).read("classes.dex")


@pytest.fixture(params=[False, True], ids=["value", "compiled-only"])
def aab(request, tmp_path):
    data = build_aab({
        "base/manifest/AndroidManifest.xml": encode_xml(BASE_MANIFEST, compiled_only=request.param),
        "base/dex/classes.dex": _dex("TestActivity.apk"),
        "base/res/xml/network_security_config.xml": encode_xml(NSC),
        "base/assets/index.android.bundle": (FIXTURES / "hermes" / "app.hbc").read_bytes(),
        "camera/manifest/AndroidManifest.xml": encode_xml(FEATURE_MANIFEST),
        "camera/dex/classes.dex": _dex("a2dp.Vol_137.apk"),
    })
    path = tmp_path / "app.aab"
    path.write_bytes(data)
    return path


def test_proto_xml_round_trip():
    el = decode_proto_xml(encode_xml(BASE_MANIFEST, compiled_only=True))
    ns = "{http://schemas.android.com/apk/res/android}"
    assert el.tag == "manifest" and el.get("package") == "com.example.expo"
    assert el.get(f"{ns}versionCode") == "12"
    app = el.find("application")
    assert app.get(f"{ns}debuggable") == "true"  # from Primitive.boolean_value
    assert app.get(f"{ns}networkSecurityConfig") == "@xml/network_security_config"  # from Reference.name
    assert el.find("uses-sdk").get(f"{ns}targetSdkVersion") == "34"  # from Primitive.int_decimal_value


def test_is_aab(aab, tmp_path):
    assert is_aab(aab)
    apk = tmp_path / "x.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"x")
    assert not is_aab(apk)


def test_manifest_analysis(aab):
    m = analyze_apk(aab)
    assert (m.package, m.version_name, m.version_code, m.target_sdk) == ("com.example.expo", "2.0", "12", 34)
    assert m.debuggable and not m.allow_backup
    perms = {p.name: p.protection_level for p in m.permissions}
    assert perms["android.permission.CAMERA"] == "dangerous"
    assert m.network_security_config.source == "base/res/xml/network_security_config.xml"
    assert m.cleartext_traffic_effective is True
    ids = {i.id for i in m.issues}
    assert {"MANIFEST_DEBUGGABLE", "NSC_BASE_CLEARTEXT", "MANIFEST_EXPORTED_UNPROTECTED"} <= ids
    # Component from the feature module is part of the merged manifest.
    feature = next(c for c in m.components if c.name == "com.example.expo.camera.UploadService")
    assert feature.exported


def test_bad_bundle(tmp_path):
    bad = tmp_path / "bad.aab"
    bad.write_bytes(build_aab({"base/manifest/AndroidManifest.xml": b"\x0a\xff\xff\xff"}))
    with pytest.raises(ManifestError):
        analyze_apk(bad)


def test_stored_with_aab_extension(aab, tmp_path):
    path, _digest, _size = store_apk(io.BytesIO(aab.read_bytes()), tmp_path / "up", 10**8)
    assert path.suffix == ".aab"


def test_hermes_bundle_in_base_assets(aab):
    from apkscope.analysis.decompiler import find_js_bundles

    (bundle,) = find_js_bundles(aab)
    assert bundle.path == "base/assets/index.android.bundle" and bundle.hermes
    ex = extract(sources_dir=None, resources_dir=None, apk_path=aab)
    assert any(b.url == "https://rn.example-shop.io/api" for b in ex.base_urls)


def test_fields_rejects_truncation():
    from apkscope.analysis.aab import ProtoError

    with pytest.raises(ProtoError):
        fields(b"\x0a\x10abc")


@pytest.mark.jadx
def test_jadx_decompiles_base_and_feature_dex(aab, jadx_available, tmp_path):
    if len(SAMPLE_APKS) < 2:
        pytest.skip("needs both sample APKs (scripts/fetch_sample_apks.sh)")
    from apkscope.analysis.decompiler import decompile
    from apkscope.config import Settings

    r = decompile(aab, tmp_path / "out", Settings())
    assert r.ok, r.log_tail
    sources = tmp_path / "out" / "sources"
    assert (sources / "tests").is_dir()  # base module dex (TestActivity)
    assert (sources / "a2dp").is_dir()  # feature module dex
