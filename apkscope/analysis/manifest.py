"""Read the AndroidManifest with androguard and turn it into a ManifestReport.

`analyze_manifest_xml` holds all the logic and works on a decoded manifest (an lxml
element), so it can be unit tested with hand-written XML. `analyze_apk` is the thin
androguard layer that decodes the binary manifest and the network security config.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any
from urllib.parse import urlunsplit

from lxml import etree

from apkscope.analysis.netsec import (
    network_security_issues,
    parse_network_security_config,
)
from apkscope.schemas import (
    Component,
    DeclaredPermission,
    DeepLink,
    IntentFilter,
    ManifestReport,
    NetworkSecurityConfig,
    Permission,
    Severity,
    StaticIssue,
)

ANDROID_NS = "http://schemas.android.com/apk/res/android"
COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")

# Android P (API 28) flipped the default for cleartext traffic to "blocked".
CLEARTEXT_DEFAULT_OFF_SDK = 28
# Android N (API 24) stopped trusting user-installed CAs by default.
USER_CA_DEFAULT_OFF_SDK = 24
# Providers were exported by default up to and including API 16.
PROVIDER_EXPORTED_DEFAULT_MAX_SDK = 16

_PROTECTION_BASE = {0: "normal", 1: "dangerous", 2: "signature", 3: "signatureOrSystem"}


class ManifestError(Exception):
    """The APK could not be opened or has no readable manifest."""


# --- small helpers -------------------------------------------------------------------


def _a(el: etree._Element, name: str) -> str | None:
    """android:<name> attribute (falls back to an un-namespaced one)."""
    value = el.get(f"{{{ANDROID_NS}}}{name}")
    if value is None:
        value = el.get(name)
    return value


def _bool(value: str | None, default: bool | None = None) -> bool | None:
    if value is None:
        return default
    v = value.strip().lower()
    if v in {"true", "1", "0xffffffff", "-1"}:
        return True
    if v in {"false", "0", "0x0"}:
        return False
    return default


def _int(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(value, 0)
    except ValueError:
        m = re.match(r"\d+", value)
        return int(m.group()) if m else None


def _full_name(name: str | None, package: str) -> str:
    if not name:
        return ""
    if name.startswith("."):
        return package + name
    if "." not in name:
        return f"{package}.{name}"
    return name


def protection_level_name(raw: str | None) -> str | None:
    """Turn '0x2', '2', 'signature|privileged' etc. into a readable base level."""
    if raw is None:
        return None
    raw = raw.strip()
    as_int = _int(raw)
    if as_int is not None and not raw.isalpha():
        return _PROTECTION_BASE.get(as_int & 0xF, raw)
    return raw.split("|")[0]


# --- intent filters, components, deep links ------------------------------------------


def _intent_filters(el: etree._Element) -> list[IntentFilter]:
    filters = []
    for f in el.findall("intent-filter"):
        filt = IntentFilter(auto_verify=bool(_bool(_a(f, "autoVerify"), False)))
        for a in f.findall("action"):
            if _a(a, "name"):
                filt.actions.append(_a(a, "name"))
        for c in f.findall("category"):
            if _a(c, "name"):
                filt.categories.append(_a(c, "name"))
        for d in f.findall("data"):
            if (s := _a(d, "scheme")) and s not in filt.schemes:
                filt.schemes.append(s)
            if (h := _a(d, "host")) and h not in filt.hosts:
                filt.hosts.append(h)
            for key in ("path", "pathPrefix", "pathPattern", "pathAdvancedPattern", "pathSuffix"):
                if (p := _a(d, key)) and p not in filt.paths:
                    filt.paths.append(p)
        filters.append(filt)
    return filters


def _component(el: etree._Element, package: str, target_sdk: int | None) -> Component:
    tag = el.tag if isinstance(el.tag, str) else ""
    filters = _intent_filters(el)
    explicit = _bool(_a(el, "exported"))
    if explicit is not None:
        exported, reason = explicit, "explicit"
    elif tag == "provider":
        exported = (target_sdk or 1) <= PROVIDER_EXPORTED_DEFAULT_MAX_SDK
        reason = "provider-default" if exported else "default"
    elif filters:
        exported, reason = True, "intent-filter"
    else:
        exported, reason = False, "default"

    authorities = [a.strip() for a in (_a(el, "authorities") or "").split(";") if a.strip()]
    target = _a(el, "targetActivity")
    return Component(
        type=tag,
        name=_full_name(_a(el, "name"), package),
        exported=exported,
        exported_reason=reason,
        permission=_a(el, "permission"),
        read_permission=_a(el, "readPermission"),
        write_permission=_a(el, "writePermission"),
        authorities=authorities,
        grant_uri_permissions=bool(_bool(_a(el, "grantUriPermissions"), False)),
        target_activity=_full_name(target, package) if target else None,
        intent_filters=filters,
    )


def _deep_links(components: list[Component]) -> list[DeepLink]:
    links: list[DeepLink] = []
    seen: set[tuple[str, str]] = set()
    for comp in components:
        if comp.type not in ("activity", "activity-alias"):
            continue
        for f in comp.intent_filters:
            if "android.intent.action.VIEW" not in f.actions or not f.schemes:
                continue
            for scheme in f.schemes:
                for host in f.hosts or [""]:
                    for path in f.paths or [""]:
                        url = urlunsplit((scheme, host, path, "", "")) if host else f"{scheme}://{path}"
                        if (comp.name, url) not in seen:
                            seen.add((comp.name, url))
                            links.append(DeepLink(component=comp.name, url=url, auto_verify=f.auto_verify))
    return links


# --- issues --------------------------------------------------------------------------


def _component_issues(
    components: list[Component], declared: dict[str, DeclaredPermission]
) -> list[StaticIssue]:
    issues = []
    for c in components:
        if not c.exported:
            continue
        guard = c.permission or (c.read_permission and c.write_permission)
        if not guard:
            if c.type == "activity" or c.type == "activity-alias":
                if c.is_launcher:
                    continue
                severity = Severity.low
            elif c.type == "provider":
                severity = Severity.high
            else:
                severity = Severity.medium
            issues.append(
                StaticIssue(
                    id="MANIFEST_EXPORTED_UNPROTECTED",
                    severity=severity,
                    title=f"Exported {c.type} without a permission",
                    detail=f"{c.name} is exported ({c.exported_reason}) and not guarded by a "
                    "permission, so any app on the device can reach it.",
                    location=c.name,
                    recommendation='Set android:exported="false" if other apps do not need it, '
                    "or protect it with a signature-level permission.",
                )
            )
            continue
        for perm in filter(None, {c.permission, c.read_permission, c.write_permission}):
            d = declared.get(perm)
            if d and d.protection_level in ("normal", "dangerous"):
                issues.append(
                    StaticIssue(
                        id="MANIFEST_WEAK_COMPONENT_PERMISSION",
                        severity=Severity.low,
                        title=f"Exported {c.type} guarded by a {d.protection_level} permission",
                        detail=f"{c.name} requires {perm}, which this app declares with "
                        f"protectionLevel={d.protection_level}; any app can request it.",
                        location=c.name,
                        recommendation='Use protectionLevel="signature" for permissions that '
                        "guard internal components.",
                    )
                )
    return issues


def _cleartext(
    explicit: bool | None, nsc: NetworkSecurityConfig | None, target_sdk: int | None
) -> tuple[bool, str]:
    sdk_default = (target_sdk or 1) < CLEARTEXT_DEFAULT_OFF_SDK
    if nsc is not None and nsc.parse_error is None:
        if nsc.base_cleartext_permitted is not None:
            return nsc.base_cleartext_permitted, "network security config base-config"
        # On API 24+ the manifest flag is ignored once a network security config exists.
        return sdk_default, f"network security config present, platform default for targetSdk {target_sdk}"
    if explicit is not None:
        return explicit, "android:usesCleartextTraffic"
    return sdk_default, f"platform default for targetSdk {target_sdk}"


# --- public API ----------------------------------------------------------------------


def analyze_manifest_xml(
    root: etree._Element,
    *,
    nsc: NetworkSecurityConfig | None = None,
    permission_details: dict[str, Any] | None = None,
    app_label: str | None = None,
) -> ManifestReport:
    """Build a ManifestReport from a decoded AndroidManifest.xml element."""
    if root is None or root.tag != "manifest":
        raise ManifestError("manifest root element not found")
    package = root.get("package") or ""
    if not package:
        raise ManifestError("manifest has no package attribute")

    uses_sdk = root.find("uses-sdk")
    min_sdk = _int(_a(uses_sdk, "minSdkVersion")) if uses_sdk is not None else None
    target_sdk = _int(_a(uses_sdk, "targetSdkVersion")) if uses_sdk is not None else None
    if target_sdk is None:
        target_sdk = min_sdk

    app = root.find("application")
    if app is None:
        app = etree.Element("application")

    details = permission_details or {}
    permissions = []
    for tag in ("uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m"):
        for p in root.findall(tag):
            name = _a(p, "name")
            if not name or any(x.name == name for x in permissions):
                continue
            info = details.get(name) or []
            permissions.append(
                Permission(
                    name=name,
                    # "dangerous|instant" -> "dangerous": flags after the base level vary by API level
                    protection_level=(info[0] or "").split("|")[0] or None if len(info) > 0 else None,
                    label=info[1] if len(info) > 1 else None,
                )
            )

    declared = [
        DeclaredPermission(
            name=_a(p, "name") or "", protection_level=protection_level_name(_a(p, "protectionLevel")) or "normal"
        )
        for p in root.findall("permission")
        if _a(p, "name")
    ]
    declared_map = {d.name: d for d in declared}

    components = [
        _component(el, package, target_sdk)
        for tag in COMPONENT_TAGS
        for el in app.findall(tag)
    ]

    debuggable = bool(_bool(_a(app, "debuggable"), False))
    allow_backup = bool(_bool(_a(app, "allowBackup"), True))
    explicit_cleartext = _bool(_a(app, "usesCleartextTraffic"))
    nsc_ref = _a(app, "networkSecurityConfig")
    cleartext, cleartext_reason = _cleartext(explicit_cleartext, nsc, target_sdk)

    issues: list[StaticIssue] = []
    if debuggable:
        issues.append(
            StaticIssue(
                id="MANIFEST_DEBUGGABLE",
                severity=Severity.high,
                title="App is debuggable",
                detail='android:debuggable="true" lets anyone with USB access attach a '
                "debugger, read app data and change behaviour at runtime.",
                location="application",
                recommendation="Never ship release builds with debuggable=true.",
            )
        )
    if allow_backup:
        issues.append(
            StaticIssue(
                id="MANIFEST_ALLOW_BACKUP",
                severity=Severity.low,
                title="App data can be backed up",
                detail="android:allowBackup is true (or unset), so app data, which may include "
                "session tokens, can be extracted with adb backup or cloud backup.",
                location="application",
                recommendation='Set android:allowBackup="false" or exclude sensitive files with '
                "dataExtractionRules / fullBackupContent.",
            )
        )
    nsc_flags_base_cleartext = bool(nsc and nsc.base_cleartext_permitted)
    if cleartext and not nsc_flags_base_cleartext:
        issues.append(
            StaticIssue(
                id="MANIFEST_CLEARTEXT_ALLOWED",
                severity=Severity.high if explicit_cleartext else Severity.medium,
                title="Cleartext HTTP traffic allowed",
                detail=f"Cleartext traffic is allowed by default for all hosts ({cleartext_reason}).",
                location="application",
                recommendation='Set android:usesCleartextTraffic="false" or add a network '
                'security config with cleartextTrafficPermitted="false".',
            )
        )
    if (target_sdk or 1) < USER_CA_DEFAULT_OFF_SDK and not (nsc and nsc.base_trust_anchors):
        issues.append(
            StaticIssue(
                id="MANIFEST_TRUSTS_USER_CA_BY_DEFAULT",
                severity=Severity.medium,
                title="User-installed CAs trusted by default",
                detail=f"targetSdk {target_sdk} is below {USER_CA_DEFAULT_OFF_SDK}, so the app "
                "trusts any CA the user installs and its TLS traffic can be intercepted.",
                location="uses-sdk",
                recommendation="Raise targetSdkVersion, or set explicit trust anchors in a "
                "network security config.",
            )
        )
    if nsc is not None:
        issues.extend(network_security_issues(nsc))
    issues.extend(_component_issues(components, declared_map))

    return ManifestReport(
        package=package,
        version_name=_a(root, "versionName"),
        version_code=_a(root, "versionCode"),
        min_sdk=min_sdk,
        target_sdk=target_sdk,
        app_label=app_label,
        debuggable=debuggable,
        allow_backup=allow_backup,
        uses_cleartext_traffic=explicit_cleartext,
        cleartext_traffic_effective=cleartext,
        cleartext_reason=cleartext_reason,
        network_security_config_ref=nsc_ref,
        network_security_config=nsc,
        permissions=permissions,
        declared_permissions=declared,
        components=components,
        deep_links=_deep_links(components),
        issues=issues,
    )


# --- androguard layer ----------------------------------------------------------------


def _quiet_androguard() -> None:
    try:
        from loguru import logger

        logger.disable("androguard")
    except ImportError:  # pragma: no cover
        pass


def _decode_xml(data: bytes) -> etree._Element | None:
    if data[:1] == b"<" or data.lstrip()[:5] == b"<?xml":
        try:
            return etree.fromstring(data)
        except etree.XMLSyntaxError:
            return None
    from androguard.core.axml import AXMLPrinter

    printer = AXMLPrinter(data)
    if not printer.is_valid():
        return None
    return printer.get_xml_obj()


def _nsc_candidates(apk: Any, ref: str | None) -> list[str]:
    candidates: list[str] = []
    if ref:
        ref = ref.strip()
        if ref.startswith("@xml/"):
            candidates.append(f"res/xml/{ref[5:]}.xml")
        elif re.fullmatch(r"@(0x)?[0-9a-fA-F]{8}", ref):
            res_id = int(ref.lstrip("@"), 16)
            try:
                arsc = apk.get_android_resources()
                for _config, value in arsc.get_resolved_res_configs(res_id) if arsc else []:
                    if isinstance(value, str) and value.endswith(".xml"):
                        candidates.append(value)
            except Exception:  # noqa: BLE001 - resource tables vary wildly; fall through
                pass
    candidates += [f for f in apk.get_files() if f.endswith("/network_security_config.xml")]
    return list(dict.fromkeys(candidates))


def load_network_security_config(apk: Any, ref: str | None) -> NetworkSecurityConfig | None:
    """Locate and parse the NSC referenced by the manifest (or the conventional file)."""
    if not ref and "res/xml/network_security_config.xml" not in apk.get_files():
        return None
    for path in _nsc_candidates(apk, ref):
        try:
            data = apk.get_file(path)
        except Exception:  # noqa: BLE001
            continue
        root = _decode_xml(data) if data else None
        if root is not None:
            nsc = parse_network_security_config(root, source=path)
            if nsc.parse_error is None or path == "res/xml/network_security_config.xml":
                return nsc
    if ref:
        return NetworkSecurityConfig(source=None, parse_error=f"could not resolve {ref}")
    return None


def _aab_permission_details(target_sdk: int | None) -> dict[str, list[str]]:
    _quiet_androguard()
    try:
        from androguard.core.api_specific_resources import load_permissions

        perms = load_permissions(target_sdk or 33)
    except Exception:  # noqa: BLE001 - permission data is a nice-to-have
        return {}
    return {name: [info.get("protectionLevel"), info.get("label"), info.get("description")] for name, info in perms.items()}


def analyze_aab(path: str | Path) -> ManifestReport:
    """Analyse an Android App Bundle: base manifest plus feature-module components."""
    import zipfile

    from apkscope.analysis.aab import BASE_MANIFEST, modules, read_xml

    try:
        zf = zipfile.ZipFile(path)
    except (OSError, zipfile.BadZipFile) as exc:
        raise ManifestError(f"could not open the bundle: {exc}") from exc
    with zf:
        root = read_xml(zf, BASE_MANIFEST)
        if root is None or root.tag != "manifest":
            raise ManifestError("not a valid App Bundle (base/manifest/AndroidManifest.xml unreadable)")
        app = root.find("application")
        if app is None:
            app = etree.SubElement(root, "application")
        # Install-time feature modules add their own components to the merged manifest.
        for module in modules(zf):
            if module == "base":
                continue
            feature = read_xml(zf, f"{module}/manifest/AndroidManifest.xml")
            feature_app = feature.find("application") if feature is not None else None
            if feature_app is not None:
                for el in feature_app:
                    if isinstance(el.tag, str) and el.tag in COMPONENT_TAGS:
                        app.append(el)

        nsc = None
        ref = _a(app, "networkSecurityConfig")
        candidates = []
        if ref and ref.startswith("@xml/"):
            candidates.append(f"base/res/xml/{ref[5:]}.xml")
        candidates.append("base/res/xml/network_security_config.xml")
        for name in candidates:
            el = read_xml(zf, name)
            if el is not None:
                nsc = parse_network_security_config(el, source=name)
                break
        if nsc is None and ref:
            nsc = NetworkSecurityConfig(parse_error=f"could not resolve {ref} in the bundle")

        uses_sdk = root.find("uses-sdk")
        target = _int(_a(uses_sdk, "targetSdkVersion")) if uses_sdk is not None else None
        label = _a(app, "label")
        return analyze_manifest_xml(
            root,
            nsc=nsc,
            permission_details=_aab_permission_details(target),
            app_label=label if label and not label.startswith("@") else None,
        )


def analyze_apk(path: str | Path) -> ManifestReport:
    """Analyse the manifest of an APK (androguard) or an App Bundle (.aab)."""
    from apkscope.analysis.aab import is_aab

    if is_aab(path):
        return analyze_aab(path)
    _quiet_androguard()
    from androguard.core.apk import APK

    try:
        apk = APK(str(path))
    except Exception as exc:  # noqa: BLE001 - androguard raises many types
        raise ManifestError(f"androguard could not open the APK: {exc}") from exc
    if not apk.is_valid_APK():
        raise ManifestError("not a valid APK (no AndroidManifest.xml)")

    root = apk.get_android_manifest_xml()
    nsc_ref = apk.get_attribute_value("application", "networkSecurityConfig")
    nsc = load_network_security_config(apk, nsc_ref)
    try:
        details = apk.get_details_permissions()
    except Exception:  # noqa: BLE001
        details = {}
    try:
        label = apk.get_app_name() or None
    except Exception:  # noqa: BLE001
        label = None
    return analyze_manifest_xml(root, nsc=nsc, permission_details=details, app_label=label)
