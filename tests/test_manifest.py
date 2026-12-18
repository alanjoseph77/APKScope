import pytest

from apkscope.analysis.manifest import (
    ManifestError,
    analyze_apk,
    analyze_manifest_xml,
    protection_level_name,
)
from apkscope.analysis.netsec import parse_network_security_config_bytes

from .conftest import FIXTURES, manifest


def ids(report):
    return [i.id for i in report.issues]


def comp(report, name):
    return next(c for c in report.components if c.name == name)


def test_basic_fields_and_permissions():
    root = manifest(
        '<uses-permission android:name="android.permission.INTERNET"/>'
        '<uses-permission android:name="android.permission.CAMERA"/>'
        '<uses-permission android:name="android.permission.CAMERA"/>'
        '<permission android:name="com.example.app.SIG" android:protectionLevel="0x2"/>'
        '<application android:allowBackup="false"/>'
    )
    details = {"android.permission.CAMERA": ["dangerous", "take pictures", "..."]}
    r = analyze_manifest_xml(root, permission_details=details)
    assert r.package == "com.example.app"
    assert (r.version_name, r.version_code, r.min_sdk, r.target_sdk) == ("1.2.3", "7", 24, 34)
    assert [p.name for p in r.permissions] == ["android.permission.INTERNET", "android.permission.CAMERA"]
    assert r.permissions[1].protection_level == "dangerous"
    assert r.declared_permissions[0].protection_level == "signature"
    assert r.allow_backup is False
    assert ids(r) == []  # modern, locked-down app: nothing to report


def test_debuggable_and_backup_flagged():
    r = analyze_manifest_xml(manifest('<application android:debuggable="true"/>'))
    assert r.debuggable
    assert "MANIFEST_DEBUGGABLE" in ids(r)
    assert "MANIFEST_ALLOW_BACKUP" in ids(r)


@pytest.mark.parametrize(
    "target,attr,expected,reason_part",
    [
        (34, "", False, "platform default"),
        (27, "", True, "platform default"),
        (34, ' android:usesCleartextTraffic="true"', True, "usesCleartextTraffic"),
        (27, ' android:usesCleartextTraffic="false"', False, "usesCleartextTraffic"),
    ],
)
def test_cleartext_resolution(target, attr, expected, reason_part):
    r = analyze_manifest_xml(manifest(f'<application android:allowBackup="false"{attr}/>', target=target))
    assert r.cleartext_traffic_effective is expected
    assert reason_part in r.cleartext_reason
    assert ("MANIFEST_CLEARTEXT_ALLOWED" in ids(r)) is expected


def test_nsc_overrides_manifest_flag():
    nsc = parse_network_security_config_bytes(
        b'<network-security-config><base-config cleartextTrafficPermitted="false"/></network-security-config>'
    )
    r = analyze_manifest_xml(
        manifest('<application android:usesCleartextTraffic="true" android:networkSecurityConfig="@xml/nsc"/>'),
        nsc=nsc,
    )
    assert r.cleartext_traffic_effective is False
    assert r.network_security_config_ref == "@xml/nsc"
    assert "MANIFEST_CLEARTEXT_ALLOWED" not in ids(r)


def test_nsc_issues_are_merged():
    nsc = parse_network_security_config_bytes((FIXTURES / "network_security_config.xml").read_bytes())
    r = analyze_manifest_xml(manifest('<application android:allowBackup="false"/>'), nsc=nsc)
    assert "NSC_DOMAIN_CLEARTEXT" in ids(r)
    assert "NSC_TRUSTS_USER_CA" in ids(r)


def test_old_target_sdk_trusts_user_cas():
    r = analyze_manifest_xml(manifest('<application android:allowBackup="false"/>', target=23, min_sdk=19))
    assert "MANIFEST_TRUSTS_USER_CA_BY_DEFAULT" in ids(r)


def test_missing_target_sdk_falls_back_to_min():
    r = analyze_manifest_xml(manifest("<application/>", target=None, min_sdk=21))
    assert r.target_sdk == 21


EXPORTS = """
<application android:allowBackup="false">
  <activity android:name=".MainActivity">
    <intent-filter>
      <action android:name="android.intent.action.MAIN"/>
      <category android:name="android.intent.category.LAUNCHER"/>
    </intent-filter>
  </activity>
  <activity android:name=".LinkActivity" android:exported="true">
    <intent-filter android:autoVerify="true">
      <action android:name="android.intent.action.VIEW"/>
      <category android:name="android.intent.category.DEFAULT"/>
      <category android:name="android.intent.category.BROWSABLE"/>
      <data android:scheme="https" android:host="app.example.com" android:pathPrefix="/orders"/>
      <data android:scheme="myapp"/>
    </intent-filter>
  </activity>
  <activity android:name="InternalActivity"/>
  <service android:name="com.example.app.sync.SyncService" android:exported="true"/>
  <service android:name=".GuardedService" android:exported="true" android:permission="com.example.app.WEAK"/>
  <receiver android:name=".BootReceiver">
    <intent-filter><action android:name="android.intent.action.BOOT_COMPLETED"/></intent-filter>
  </receiver>
  <receiver android:name=".Hidden" android:exported="false">
    <intent-filter><action android:name="x.y.Z"/></intent-filter>
  </receiver>
  <provider android:name=".DataProvider" android:authorities="com.example.app.data;com.example.app.files" android:grantUriPermissions="true"/>
  <activity-alias android:name=".Alias" android:targetActivity=".MainActivity" android:exported="true"/>
</application>
<permission android:name="com.example.app.WEAK" android:protectionLevel="normal"/>
"""


def test_exported_component_resolution():
    r = analyze_manifest_xml(manifest(EXPORTS, target=30))
    assert comp(r, "com.example.app.MainActivity").exported_reason == "intent-filter"
    assert comp(r, "com.example.app.MainActivity").is_launcher
    assert comp(r, "com.example.app.LinkActivity").exported_reason == "explicit"
    assert comp(r, "com.example.app.InternalActivity").exported is False
    assert comp(r, "com.example.app.sync.SyncService").exported is True
    assert comp(r, "com.example.app.BootReceiver").exported_reason == "intent-filter"
    assert comp(r, "com.example.app.Hidden").exported is False
    provider = comp(r, "com.example.app.DataProvider")
    assert provider.exported is False and provider.exported_reason == "default"
    assert provider.authorities == ["com.example.app.data", "com.example.app.files"]
    assert provider.grant_uri_permissions
    assert comp(r, "com.example.app.Alias").target_activity == "com.example.app.MainActivity"


def test_exported_component_issues():
    r = analyze_manifest_xml(manifest(EXPORTS, target=30))
    unprotected = {i.location: i.severity.value for i in r.issues if i.id == "MANIFEST_EXPORTED_UNPROTECTED"}
    assert "com.example.app.MainActivity" not in unprotected  # launcher is expected to be exported
    assert unprotected["com.example.app.LinkActivity"] == "low"
    assert unprotected["com.example.app.sync.SyncService"] == "medium"
    assert unprotected["com.example.app.BootReceiver"] == "medium"
    weak = [i for i in r.issues if i.id == "MANIFEST_WEAK_COMPONENT_PERMISSION"]
    assert [i.location for i in weak] == ["com.example.app.GuardedService"]


def test_old_provider_exported_by_default():
    r = analyze_manifest_xml(
        manifest('<application><provider android:name=".P" android:authorities="a"/></application>', target=16, min_sdk=10)
    )
    p = comp(r, "com.example.app.P")
    assert p.exported and p.exported_reason == "provider-default"
    assert any(i.id == "MANIFEST_EXPORTED_UNPROTECTED" and i.severity.value == "high" for i in r.issues)


def test_deep_links():
    r = analyze_manifest_xml(manifest(EXPORTS, target=30))
    urls = {d.url: d for d in r.deep_links}
    assert "https://app.example.com/orders" in urls
    assert urls["https://app.example.com/orders"].auto_verify
    assert "myapp://app.example.com/orders" in urls  # data elements combine within a filter


def test_rejects_non_manifest():
    from lxml import etree

    with pytest.raises(ManifestError):
        analyze_manifest_xml(etree.fromstring(b"<foo/>"))
    with pytest.raises(ManifestError):
        analyze_manifest_xml(etree.fromstring(b"<manifest/>"))


@pytest.mark.parametrize(
    "raw,expected",
    [("0x2", "signature"), ("1", "dangerous"), ("0x12", "signature"), ("signature|privileged", "signature"), (None, None)],
)
def test_protection_level_name(raw, expected):
    assert protection_level_name(raw) == expected


def test_analyze_apk_rejects_garbage(tmp_path):
    bad = tmp_path / "bad.apk"
    bad.write_bytes(b"PK\x03\x04 not really a zip")
    with pytest.raises(ManifestError):
        analyze_apk(bad)


@pytest.mark.sample_apk
def test_analyze_real_apk(sample_apk):
    r = analyze_apk(sample_apk)
    assert r.package
    assert r.target_sdk
    assert r.components



def test_nsc_resource_id_resolution():
    """A hex resource reference (how androguard prints @xml/...) resolves to the XML file
    and the binary XML decodes. Uses the a2dp sample, which ships res/xml/widget.xml."""
    from androguard.core.apk import APK

    from apkscope.analysis.manifest import _decode_xml, _nsc_candidates, load_network_security_config

    from .conftest import FIXTURES

    path = FIXTURES / "apks" / "a2dp.Vol_137.apk"
    if not path.exists():
        pytest.skip("a2dp sample not fetched (scripts/fetch_sample_apks.sh)")
    apk = APK(str(path))
    res_id = apk.get_android_resources().get_res_id_by_key(apk.get_package(), "xml", "widget")
    ref = f"@{res_id:08X}"
    assert _nsc_candidates(apk, ref)[0] == "res/xml/widget.xml"
    assert _decode_xml(apk.get_file("res/xml/widget.xml")).tag == "appwidget-provider"
    # It is not a network security config, so loading reports that rather than crashing.
    nsc = load_network_security_config(apk, ref)
    assert nsc is not None and nsc.parse_error
